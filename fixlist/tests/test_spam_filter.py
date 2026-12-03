"""Spam filter: moderator rules that trash matching anonymous uploads, and their statistics."""

import json
import re
from datetime import timedelta
from unittest import mock, skipUnless

from django.contrib.auth.models import Group, User
from django.core.cache import cache
from django.core.exceptions import ValidationError
from django.test import Client, TestCase, TransactionTestCase
from django.urls import reverse
from django.utils import timezone

from fixlist import regex_engine, spam_filter
from fixlist.models import (
    InfectionCase, InfectionCaseLog, SiteConfig, SpamFilterHit, SpamFilterRule, UploadedLog, UploadedLogStat,
    update_uploaded_log_stat_snapshot,
)
from fixlist.upload_utils import restore_uploaded_log
from fixlist.views.utils import _purge_old_trash

SPAM_TEXT = 'Best casino bonus here\nvisit now'


def _make_moderator(username='mod', password='pw'):
    user = User.objects.create_user(username=username, password=password)
    group, _ = Group.objects.get_or_create(name='moderator')
    user.groups.add(group)
    return user


def _rule(**fields):
    fields.setdefault('name', 'casino')
    return SpamFilterRule.objects.create(**fields)


def _upload(client, text=SPAM_TEXT, username='spammer'):
    return client.post(reverse('upload_log'), {'forum_username': username, 'log_text': text})


class SpamFilterRuleCleanTests(TestCase):
    def test_rule_without_conditions_is_rejected(self):
        with self.assertRaises(ValidationError):
            SpamFilterRule(name='empty').full_clean()

    def test_length_bound_alone_is_a_condition(self):
        SpamFilterRule(name='short', max_content_length=50).full_clean()
        SpamFilterRule(name='huge', min_content_length=100_000).full_clean()

    def test_min_zero_alone_is_rejected(self):
        with self.assertRaises(ValidationError) as ctx:
            SpamFilterRule(name='all', min_content_length=0).full_clean()
        self.assertIn('min_content_length', ctx.exception.message_dict)

    def test_min_above_max_is_rejected(self):
        with self.assertRaises(ValidationError) as ctx:
            SpamFilterRule(name='x', min_content_length=10, max_content_length=5).full_clean()
        self.assertIn('max_content_length', ctx.exception.message_dict)

    def test_empty_match_pattern_is_rejected(self):
        with self.assertRaises(ValidationError) as ctx:
            SpamFilterRule(name='x', content_pattern='a*').full_clean()
        self.assertIn('every upload', ctx.exception.message_dict['content_pattern'][0])

    def test_invalid_pattern_is_rejected(self):
        with self.assertRaises(ValidationError) as ctx:
            SpamFilterRule(name='x', username_pattern='(').full_clean()
        self.assertIn('username_pattern', ctx.exception.message_dict)

    @skipUnless(regex_engine.RE2_AVAILABLE, 're2 not installed')
    def test_lookaround_is_rejected_with_re2(self):
        with self.assertRaises(ValidationError):
            SpamFilterRule(name='x', content_pattern='casino(?=bonus)').full_clean()


class SpamFilterMatchingTests(TestCase):
    def _match(self, content=SPAM_TEXT, forum_username='spammer', original_filename='pasted.txt', log_type='Unknown'):
        return spam_filter.match_rule(
            content=content, forum_username=forum_username,
            original_filename=original_filename, log_type=log_type,
        )

    def test_all_set_conditions_must_hold(self):
        rule = _rule(content_pattern='casino', log_types=['Unknown'])
        self.assertEqual(self._match(), rule)
        self.assertIsNone(self._match(log_type='FRST'))
        self.assertIsNone(self._match(content='a normal log'))

    def test_username_and_filename_patterns(self):
        rule = _rule(username_pattern='^spam', filename_pattern=r'\.txt$')
        self.assertEqual(self._match(), rule)
        self.assertIsNone(self._match(forum_username='helpme'))
        self.assertIsNone(self._match(original_filename='log.zip'))

    def test_length_bounds_are_inclusive(self):
        rule = _rule(min_content_length=5, max_content_length=10)
        self.assertEqual(self._match(content='x' * 5), rule)
        self.assertEqual(self._match(content='x' * 10), rule)
        self.assertIsNone(self._match(content='x' * 4))
        self.assertIsNone(self._match(content='x' * 11))

    def test_length_combined_with_regex(self):
        rule = _rule(content_pattern='casino', max_content_length=100)
        self.assertEqual(self._match(), rule)
        self.assertIsNone(self._match(content='casino ' + 'x' * 200))

    def test_ignore_case(self):
        _rule(content_pattern='CASINO', ignore_case=False)
        self.assertIsNone(self._match())
        rule = _rule(name='ci', content_pattern='CASINO')
        self.assertEqual(self._match(), rule)

    def test_content_anchors_match_per_line(self):
        rule = _rule(content_pattern='^visit now$')
        self.assertEqual(self._match(), rule)

    def test_inline_flags_work_without_re2(self):
        with mock.patch.object(regex_engine, '_re2', None):
            rule = _rule(content_pattern='(?s)casino.*now$')
            self.assertEqual(self._match(), rule)

    def test_disabled_rule_is_ignored(self):
        _rule(content_pattern='casino', is_enabled=False)
        self.assertIsNone(self._match())

    def test_cache_follows_edits(self):
        rule = _rule(content_pattern='casino')
        self.assertEqual(self._match(), rule)
        rule.content_pattern = 'lottery'
        rule.save()
        self.assertIsNone(self._match())
        rule.delete()
        self.assertIsNone(self._match(content='lottery'))


class SpamFilterUploadTests(TestCase):
    def setUp(self):
        cache.clear()
        self.rule = _rule(content_pattern='casino')

    def test_anonymous_match_is_trashed_without_analysis(self):
        response = _upload(self.client)
        self.assertEqual(response.status_code, 302)
        log = UploadedLog.objects.get()
        self.assertIsNotNone(log.deleted_at)
        self.assertTrue(log.is_spam)
        self.assertEqual(log.spam_rule, self.rule)
        self.assertEqual(log.total_line_count, 0)
        self.assertEqual(log.log_type, 'Unknown')
        self.assertEqual(self.client.session['upload_success_id'], log.upload_id)
        self.assertFalse(UploadedLogStat.objects.filter(source_id=log.pk).exists())
        hit = SpamFilterHit.objects.get()
        self.assertEqual(hit.rule, self.rule)
        self.assertEqual(hit.rule_name, 'casino')
        self.assertEqual(hit.upload, log)
        self.assertEqual(hit.source, SpamFilterHit.SOURCE_UPLOAD)
        self.assertEqual(hit.forum_username, 'spammer')
        self.assertEqual(hit.original_filename, 'pasted.txt')
        self.assertEqual(hit.content_length, len(SPAM_TEXT))
        self.assertEqual(hit.content_excerpt, SPAM_TEXT)

    def test_excerpt_is_capped(self):
        _upload(self.client, text='casino ' + 'x' * 3000)
        hit = SpamFilterHit.objects.get()
        self.assertEqual(len(hit.content_excerpt), SpamFilterHit.EXCERPT_CHARS)
        self.assertEqual(hit.content_length, 3007)

    def test_success_page_looks_the_same(self):
        _upload(self.client, text='a normal log line')
        normal = self.client.get(reverse('upload_log')).content.decode()
        _upload(self.client)
        spam = self.client.get(reverse('upload_log')).content.decode()
        normal_id = UploadedLog.objects.get(is_spam=False).upload_id
        spam_id = UploadedLog.objects.get(is_spam=True).upload_id
        self.assertIn(spam_id, spam)

        def masked(page, upload_id):
            return re.sub(r'value="[A-Za-z0-9]{32,}"', 'value="CSRF"', page.replace(upload_id, 'ID'))

        self.assertEqual(masked(normal, normal_id), masked(spam, spam_id))

    def test_anonymous_non_match_is_kept(self):
        _upload(self.client, text='a normal log line')
        log = UploadedLog.objects.get()
        self.assertIsNone(log.deleted_at)
        self.assertFalse(log.is_spam)
        self.assertEqual(log.total_line_count, 1)
        self.assertFalse(SpamFilterHit.objects.exists())

    def test_logged_in_upload_is_not_filtered(self):
        User.objects.create_user(username='alice', password='pw')
        self.client.login(username='alice', password='pw')
        _upload(self.client)
        log = UploadedLog.objects.get()
        self.assertIsNone(log.deleted_at)
        self.assertFalse(log.is_spam)
        self.assertTrue(log.uploaded_logged_in)
        self.assertFalse(SpamFilterHit.objects.exists())

    def test_restored_spam_joins_the_uploaders_case(self):
        helper = User.objects.create_user(username='helper', password='pw')
        case = InfectionCase.objects.create(owner=helper, username='spammer')
        _upload(self.client)
        log = UploadedLog.objects.get()
        self.assertFalse(InfectionCaseLog.objects.filter(case=case).exists())
        restore_uploaded_log(log)
        log.refresh_from_db()
        self.assertTrue(InfectionCaseLog.objects.filter(case=case, uploaded_log=log).exists())
        self.assertEqual(log.recipient_user, helper)

    def test_moderator_restores_spam_in_any_channel(self):
        helper = User.objects.create_user(username='helper', password='pw')
        _upload(self.client)
        log = UploadedLog.objects.get()
        UploadedLog.objects.filter(pk=log.pk).update(recipient_user=helper)
        User.objects.create_user(username='alice', password='pw')
        self.client.login(username='alice', password='pw')
        self.client.post(reverse('uploads_trash'), {'action': 'restore', 'upload_id': log.upload_id})
        log.refresh_from_db()
        self.assertIsNotNone(log.deleted_at)
        _make_moderator()
        self.client.login(username='mod', password='pw')
        self.client.post(reverse('uploads_trash'), {
            'action': 'restore_selected', 'selected_upload_ids': [log.upload_id], 'channel': 'all',
        })
        log.refresh_from_db()
        self.assertIsNone(log.deleted_at)

    def test_trash_offers_moderators_restore_of_spam(self):
        helper = User.objects.create_user(username='helper', password='pw')
        _upload(self.client)
        UploadedLog.objects.update(recipient_user=helper)
        _make_moderator()
        self.client.login(username='mod', password='pw')
        response = self.client.get(reverse('uploads_trash'), {'channel': 'all', 'spam': '1'})
        self.assertTrue(response.context['uploads'][0].can_restore)
        self.assertContains(response, 'title="restore this upload from trash"')

    def test_moderator_cannot_restore_other_channels_non_spam(self):
        helper = User.objects.create_user(username='helper', password='pw')
        log = UploadedLog.objects.create(
            forum_username='x', original_filename='x.txt', content='x', recipient_user=helper,
            deleted_at=timezone.now(),
        )
        _make_moderator()
        self.client.login(username='mod', password='pw')
        self.client.post(reverse('uploads_trash'), {'action': 'restore', 'upload_id': log.upload_id})
        log.refresh_from_db()
        self.assertIsNotNone(log.deleted_at)

    def test_restore_clears_spam_and_analyzes(self):
        _upload(self.client)
        log = UploadedLog.objects.get()
        User.objects.create_user(username='alice', password='pw')
        self.client.login(username='alice', password='pw')
        response = self.client.post(reverse('uploads_trash'), {'action': 'restore', 'upload_id': log.upload_id})
        self.assertEqual(response.status_code, 302)
        log.refresh_from_db()
        self.assertIsNone(log.deleted_at)
        self.assertFalse(log.is_spam)
        self.assertIsNone(log.spam_rule)
        self.assertEqual(log.total_line_count, 2)
        self.assertTrue(UploadedLogStat.objects.filter(source_id=log.pk).exists())
        self.assertIsNotNone(SpamFilterHit.objects.get().restored_at)

    def test_bulk_restore_clears_spam(self):
        _upload(self.client)
        log = UploadedLog.objects.get()
        User.objects.create_user(username='alice', password='pw')
        self.client.login(username='alice', password='pw')
        self.client.post(reverse('uploads_trash'), {
            'action': 'restore_selected', 'selected_upload_ids': [log.upload_id], 'channel': 'all',
        })
        log.refresh_from_db()
        self.assertIsNone(log.deleted_at)
        self.assertFalse(log.is_spam)
        self.assertIsNotNone(SpamFilterHit.objects.get().restored_at)

    def test_hits_outlive_purged_log_and_deleted_rule(self):
        _upload(self.client)
        UploadedLog.objects.update(deleted_at=timezone.now() - timedelta(days=8))
        _purge_old_trash()
        self.assertFalse(UploadedLog.objects.exists())
        self.rule.delete()
        hit = SpamFilterHit.objects.get()
        self.assertIsNone(hit.upload)
        self.assertIsNone(hit.rule)
        self.assertEqual(hit.rule_name, 'casino')

    def test_trash_lists_spam_mark_and_filter(self):
        _upload(self.client)
        _upload(self.client, text='a normal log line')
        UploadedLog.objects.filter(is_spam=False).update(deleted_at=timezone.now())
        User.objects.create_user(username='alice', password='pw')
        self.client.login(username='alice', password='pw')
        everything = self.client.get(reverse('uploads_trash'), {'channel': 'all'})
        self.assertContains(everything, 'spam: casino')
        self.assertEqual(everything.context['page_obj'].paginator.count, 2)
        only_spam = self.client.get(reverse('uploads_trash'), {'channel': 'all', 'spam': '1'})
        self.assertEqual(only_spam.context['page_obj'].paginator.count, 1)
        self.assertIn('spam=1', only_spam.context['username_link_query'])


class SpamRulePagesPermissionTests(TestCase):
    URL_NAMES = ['spam_rules', 'add_spam_rule', 'spam_stats']

    def test_anonymous_redirected_to_login(self):
        for name in self.URL_NAMES:
            self.assertEqual(self.client.get(reverse(name)).status_code, 302, name)

    def test_regular_user_forbidden(self):
        User.objects.create_user(username='alice', password='pw')
        self.client.login(username='alice', password='pw')
        for name in self.URL_NAMES:
            self.assertEqual(self.client.get(reverse(name)).status_code, 403, name)
        rule = _rule(content_pattern='casino')
        self.assertEqual(self.client.post(reverse('delete_spam_rule', args=[rule.pk])).status_code, 403)
        self.assertEqual(self.client.post(reverse('apply_spam_rules')).status_code, 403)

    def test_moderator_can_view(self):
        _make_moderator()
        self.client.login(username='mod', password='pw')
        for name in self.URL_NAMES:
            self.assertEqual(self.client.get(reverse(name)).status_code, 200, name)


class SpamRuleCrudTests(TestCase):
    def setUp(self):
        self.moderator = _make_moderator()
        self.client = Client()
        self.client.login(username='mod', password='pw')

    def test_create_rule(self):
        response = self.client.post(reverse('add_spam_rule'), {
            'name': 'short junk',
            'log_types': ['Unknown', 'FRST'],
            'max_content_length': '200',
            'ignore_case': 'on',
            'is_enabled': 'on',
        })
        self.assertRedirects(response, reverse('spam_rules'))
        rule = SpamFilterRule.objects.get()
        self.assertEqual(rule.log_types, ['Unknown', 'FRST'])
        self.assertIsNone(rule.min_content_length)
        self.assertEqual(rule.max_content_length, 200)
        self.assertEqual(rule.created_by, self.moderator)

    def test_new_rule_form_checks_unknown(self):
        response = self.client.get(reverse('add_spam_rule'))
        self.assertEqual(response.context['form']['log_types'], ['Unknown'])
        self.assertContains(response, 'value="Unknown" data-test-list="log_types" checked')
        self.assertNotContains(response, 'value="FRST" data-test-list="log_types" checked')

    def test_unknown_log_type_is_rejected(self):
        response = self.client.post(reverse('add_spam_rule'), {'name': 'x', 'log_types': ['NoSuchType']})
        self.assertEqual(response.status_code, 200)
        self.assertFalse(SpamFilterRule.objects.exists())

    def test_form_offers_log_types_and_warns_about_stale_ones(self):
        rule = _rule(content_pattern='casino')
        SpamFilterRule.objects.filter(pk=rule.pk).update(log_types=['Unknown', 'GoneType'])
        response = self.client.get(reverse('edit_spam_rule', args=[rule.pk]))
        self.assertIn('Unknown', response.context['log_type_choices'])
        self.assertIn('FRST', response.context['log_type_choices'])
        self.assertNotIn('GoneType', response.context['log_type_choices'])
        self.assertEqual(response.context['stale_log_types'], ['GoneType'])
        self.assertContains(response, 'value="Unknown" data-test-list="log_types" checked')

    def test_log_type_alone_is_not_a_rule(self):
        with self.assertRaises(ValidationError):
            SpamFilterRule(name='x', log_types=['Unknown']).full_clean()
        response = self.client.post(reverse('add_spam_rule'), {'name': 'x', 'log_types': ['Unknown']})
        self.assertEqual(response.status_code, 200)
        self.assertFalse(SpamFilterRule.objects.exists())
        data = self._test(content='hello', log_types=['Unknown'])
        self.assertFalse(data['matches'])
        self.assertIn('rule', data['errors'])

    def test_log_type_narrows_a_regex(self):
        SpamFilterRule(name='x', content_pattern='hello', log_types=['Unknown']).full_clean()
        data = self._test(content='hello', content_pattern='hello', log_types=['Unknown'])
        self.assertTrue(data['matches'])
        self.assertEqual(data['fields'][-1], {'label': 'log type', 'matches': True})
        data = self._test(content='hello', content_pattern='hello', log_types=['FRST'])
        self.assertFalse(data['matches'])

    def test_saving_without_a_stale_log_type_is_refused(self):
        rule = _rule(content_pattern='casino')
        SpamFilterRule.objects.filter(pk=rule.pk).update(log_types=['GoneType'])
        response = self.client.post(reverse('edit_spam_rule', args=[rule.pk]), {
            'name': 'casino', 'content_pattern': 'casino', 'notes': 'edited', 'is_enabled': 'on',
        })
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'GoneType no longer exists')
        rule.refresh_from_db()
        self.assertEqual((rule.log_types, rule.notes), (['GoneType'], ''))
        self.client.post(reverse('edit_spam_rule', args=[rule.pk]), {
            'name': 'casino', 'content_pattern': 'casino', 'log_types': ['Unknown'], 'is_enabled': 'on',
        })
        rule.refresh_from_db()
        self.assertEqual(rule.log_types, ['Unknown'])

    def test_create_rule_without_conditions_fails(self):
        response = self.client.post(reverse('add_spam_rule'), {'name': 'nothing', 'is_enabled': 'on'})
        self.assertEqual(response.status_code, 200)
        self.assertFalse(SpamFilterRule.objects.exists())

    def test_create_rule_with_bad_length_fails(self):
        response = self.client.post(reverse('add_spam_rule'), {'name': 'x', 'min_content_length': 'abc'})
        self.assertEqual(response.status_code, 200)
        self.assertFalse(SpamFilterRule.objects.exists())

    def test_edit_toggle_delete(self):
        rule = _rule(content_pattern='casino')
        self.client.post(reverse('edit_spam_rule', args=[rule.pk]), {
            'name': 'renamed', 'content_pattern': 'lottery', 'is_enabled': 'on',
        })
        rule.refresh_from_db()
        self.assertEqual((rule.name, rule.content_pattern, rule.ignore_case), ('renamed', 'lottery', False))
        self.client.post(reverse('toggle_spam_rule', args=[rule.pk]))
        rule.refresh_from_db()
        self.assertFalse(rule.is_enabled)
        self.client.post(reverse('delete_spam_rule', args=[rule.pk]))
        self.assertFalse(SpamFilterRule.objects.exists())

    def test_list_shows_hit_counts(self):
        rule = _rule(content_pattern='casino')
        SpamFilterHit.objects.create(rule=rule, rule_name=rule.name)
        SpamFilterHit.objects.create(rule=rule, rule_name=rule.name, restored_at=timezone.now())
        response = self.client.get(reverse('spam_rules'))
        listed = response.context['rules'][0]
        self.assertEqual((listed.hit_total, listed.restored_total), (2, 1))

    def _test(self, **payload):
        response = self.client.post(
            reverse('test_spam_rule_api'), data=json.dumps(payload), content_type='application/json',
        )
        self.assertEqual(response.status_code, 200)
        return response.json()

    def test_test_api_reports_matches(self):
        data = self._test(content=SPAM_TEXT, forum_username='spammer', content_pattern='casino',
                          username_pattern='^spam', max_content_length='100')
        self.assertTrue(data['matches'])
        self.assertEqual(data['content_length'], len(SPAM_TEXT))
        self.assertTrue(data['length_ok'])
        self.assertEqual([f['matches'] for f in data['fields']], [True, True])
        data = self._test(content=SPAM_TEXT, content_pattern='casino', max_content_length='5')
        self.assertFalse(data['matches'])
        self.assertFalse(data['length_ok'])

    def test_test_api_reports_pattern_errors(self):
        data = self._test(content=SPAM_TEXT, content_pattern='(')
        self.assertFalse(data['matches'])
        self.assertIn('content_pattern', data['errors'])


class SpamRuleLogsPreviewTests(TestCase):
    def setUp(self):
        _make_moderator()
        self.client.login(username='mod', password='pw')
        self.spam = UploadedLog.objects.create(forum_username='a', original_filename='a.txt', content=SPAM_TEXT)
        self.protected = UploadedLog.objects.create(
            forum_username='b', original_filename='b.txt', content=SPAM_TEXT, is_protected=True,
        )
        self.restored = UploadedLog.objects.create(
            forum_username='c', original_filename='c.txt', content=SPAM_TEXT, spam_exempt=True,
        )
        self.trashed = UploadedLog.objects.create(
            forum_username='d', original_filename='d.txt', content=SPAM_TEXT, deleted_at=timezone.now(),
        )
        UploadedLog.objects.create(forum_username='e', original_filename='e.txt', content='normal')

    def _preview(self, **payload):
        response = self.client.post(
            reverse('test_spam_rule_logs_api'), data=json.dumps(payload), content_type='application/json',
        )
        self.assertEqual(response.status_code, 200)
        return response.json()

    def test_lists_matches_with_flags(self):
        helpers = UploadedLog.objects.create(
            forum_username='f', original_filename='f.txt', content=SPAM_TEXT, uploaded_logged_in=True,
        )
        data = self._preview(content_pattern='casino', max_content_length=str(len(SPAM_TEXT)))
        self.assertEqual(data['logs_scanned'], 6)
        self.assertFalse(data['timed_out'])
        by_id = {match['upload_id']: match for match in data['matches']}
        self.assertEqual(
            set(by_id),
            {self.spam.upload_id, self.protected.upload_id, self.restored.upload_id, self.trashed.upload_id,
             helpers.upload_id},
        )
        self.assertTrue(by_id[self.trashed.upload_id]['trashed'])
        self.assertFalse(by_id[self.spam.upload_id]['trashed'])
        self.assertTrue(by_id[helpers.upload_id]['from_helper'])
        self.assertEqual(
            (by_id[self.spam.upload_id]['protected'], by_id[self.spam.upload_id]['restored']), (False, False),
        )
        self.assertTrue(by_id[self.protected.upload_id]['protected'])
        self.assertTrue(by_id[self.restored.upload_id]['restored'])
        self.assertEqual(by_id[self.spam.upload_id]['content_length'], len(SPAM_TEXT))
        self.assertEqual(by_id[self.spam.upload_id]['channel'], 'general')
        self.assertNotIn('content', by_id[self.spam.upload_id])

    def test_metadata_and_length_only_rules(self):
        data = self._preview(username_pattern='^e$')
        self.assertEqual([m['forum_username'] for m in data['matches']], ['e'])
        data = self._preview(max_content_length='6')
        self.assertEqual([m['forum_username'] for m in data['matches']], ['e'])

    def test_reports_errors_instead_of_scanning(self):
        self.assertIn('content_pattern', self._preview(content_pattern='(')['errors'])
        self.assertIn('rule', self._preview()['errors'])

    def test_scan_limits(self):
        rule = SpamFilterRule(name='x', content_pattern='casino')
        limited = spam_filter.preview_draft_rule(rule, max_logs=1)
        self.assertEqual(limited['logs_scanned'], 1)
        timed_out = spam_filter.preview_draft_rule(rule, time_budget_s=-1)
        self.assertTrue(timed_out['timed_out'])
        self.assertEqual(timed_out['logs_scanned'], 0)

    def test_regular_user_forbidden(self):
        User.objects.create_user(username='alice', password='pw')
        self.client.login(username='alice', password='pw')
        response = self.client.post(
            reverse('test_spam_rule_logs_api'), data='{}', content_type='application/json',
        )
        self.assertEqual(response.status_code, 403)


class ApplySpamRulesTests(TestCase):
    def setUp(self):
        cache.clear()
        _make_moderator()
        self.client.login(username='mod', password='pw')
        self.rule = _rule(content_pattern='casino')
        self.spam = UploadedLog.objects.create(forum_username='a', original_filename='a.txt', content=SPAM_TEXT)
        self.other_spam = UploadedLog.objects.create(forum_username='b', original_filename='b.txt', content=SPAM_TEXT)
        self.protected = UploadedLog.objects.create(
            forum_username='c', original_filename='c.txt', content=SPAM_TEXT, is_protected=True,
        )
        self.trashed = UploadedLog.objects.create(
            forum_username='d', original_filename='d.txt', content=SPAM_TEXT, deleted_at=timezone.now(),
        )
        self.clean = UploadedLog.objects.create(forum_username='e', original_filename='e.txt', content='normal')

    def _apply(self):
        return self.client.post(reverse('apply_spam_rules'))

    def test_trashes_all_live_unprotected_matches(self):
        response = self._apply()
        self.assertRedirects(response, reverse('spam_rules'))
        for log in (self.spam, self.other_spam, self.protected, self.trashed, self.clean):
            log.refresh_from_db()
        for log in (self.spam, self.other_spam):
            self.assertIsNotNone(log.deleted_at)
            self.assertTrue(log.is_spam)
            self.assertEqual(log.spam_rule, self.rule)
        self.assertIsNone(self.protected.deleted_at)
        self.assertFalse(self.trashed.is_spam)
        self.assertIsNone(self.clean.deleted_at)
        hit = SpamFilterHit.objects.get(upload=self.spam)
        self.assertEqual(hit.source, SpamFilterHit.SOURCE_RETROACTIVE)
        self.assertEqual(hit.content_length, len(SPAM_TEXT))
        self.assertEqual(hit.content_excerpt, SPAM_TEXT)
        self.assertEqual(SpamFilterHit.objects.count(), 2)
        self.assertFalse(UploadedLogStat.objects.filter(source_id=self.spam.pk).exists())
        self.assertTrue(UploadedLogStat.objects.filter(source_id=self.clean.pk).exists())

    def test_runs_in_the_background_outside_tests(self):
        with self.settings(TESTING=False), mock.patch.object(spam_filter.background, 'start') as start:
            response = self._apply()
        start.assert_called_once()
        self.assertEqual(start.call_args.args[0], spam_filter._apply_to_existing_job)
        self.assertContains(self.client.get(reverse('spam_rules')), 'in the background')
        self.assertEqual(response.status_code, 302)

    def test_one_run_at_a_time_across_workers(self):
        SiteConfig.update_solo(spam_apply_until=timezone.now() + timedelta(minutes=5))
        self._apply()
        self.spam.refresh_from_db()
        self.assertIsNone(self.spam.deleted_at)
        self.assertContains(self.client.get(reverse('spam_rules')), 'being applied to existing logs already')
        # A lease left behind by a worker that died expires.
        SiteConfig.update_solo(spam_apply_until=timezone.now() - timedelta(seconds=1))
        self._apply()
        self.spam.refresh_from_db()
        self.assertIsNotNone(self.spam.deleted_at)
        self.assertIsNone(SiteConfig.get_solo().spam_apply_until)

    def test_nothing_to_apply_without_enabled_rules(self):
        SpamFilterRule.objects.update(is_enabled=False)
        with mock.patch.object(spam_filter, 'apply_to_existing') as apply:
            self._apply()
        apply.assert_not_called()
        self.assertContains(self.client.get(reverse('spam_rules')), 'No spam rule is enabled')

    def test_logs_changed_during_the_scan_are_left_alone(self):
        matches = spam_filter._scan_filterable_logs()
        UploadedLog.objects.filter(pk=self.spam.pk).update(is_protected=True)
        UploadedLog.objects.filter(pk=self.other_spam.pk).update(deleted_at=timezone.now())
        self.assertEqual(spam_filter._trash_matches(matches), 0)
        self.spam.refresh_from_db()
        self.other_spam.refresh_from_db()
        self.assertIsNone(self.spam.deleted_at)
        self.assertFalse(self.other_spam.is_spam)
        self.assertFalse(SpamFilterHit.objects.exists())
        self.assertTrue(UploadedLogStat.objects.filter(source_id=self.spam.pk).exists())

    def test_get_is_not_allowed(self):
        self.assertEqual(self.client.get(reverse('apply_spam_rules')).status_code, 405)

    def test_applies_every_enabled_rule(self):
        by_name = _rule(name='by name', username_pattern='^e$')
        _rule(name='disabled', filename_pattern='^d', is_enabled=False)
        self._apply()
        self.clean.refresh_from_db()
        self.assertEqual(self.clean.spam_rule, by_name)
        self.assertEqual(SpamFilterHit.objects.count(), 3)

    def test_helpers_logs_are_left_out(self):
        helpers = UploadedLog.objects.create(
            forum_username='f', original_filename='f.txt', content=SPAM_TEXT, uploaded_logged_in=True,
        )
        merged = UploadedLog.objects.create(
            forum_username='g', original_filename='g.txt', content=SPAM_TEXT,
            created_by=User.objects.create_user(username='helper', password='pw'),
        )
        unknown = UploadedLog.objects.create(
            forum_username='h', original_filename='h.txt', content=SPAM_TEXT, uploaded_logged_in=None,
        )
        self._apply()
        for log in (helpers, merged, unknown):
            log.refresh_from_db()
        self.assertIsNone(helpers.deleted_at)
        self.assertIsNone(merged.deleted_at)
        self.assertTrue(unknown.is_spam)

    def test_length_bounds_without_content_regex(self):
        self.rule.delete()
        _rule(name='short', max_content_length=len('normal'))
        self._apply()
        self.assertEqual(list(UploadedLog.objects.filter(is_spam=True)), [self.clean])

    def test_restored_logs_are_never_trashed_again(self):
        self._apply()
        self.spam.refresh_from_db()
        restore_uploaded_log(self.spam)
        UploadedLog.objects.filter(pk=self.clean.pk).update(deleted_at=timezone.now())
        self.clean.refresh_from_db()
        restore_uploaded_log(self.clean)  # trashed by hand, not by the filter
        _rule(name='normal', content_pattern='normal')
        self._apply()
        self.assertFalse(UploadedLog.objects.trashed().filter(pk__in=[self.spam.pk, self.clean.pk]).exists())

    def test_copy_keeps_the_exemption(self):
        helper = User.objects.create_user(username='helper', password='pw')
        UploadedLog.objects.filter(pk=self.spam.pk).update(recipient_user=helper, spam_exempt=True)
        self.client.post(reverse('uploaded_logs'), {'action': 'copy_to_me', 'upload_id': self.spam.upload_id})
        copy = UploadedLog.objects.exclude(pk=self.spam.pk).get(forum_username='a')
        self.assertTrue(copy.spam_exempt)
        self.assertTrue(copy.uploaded_logged_in)

    def test_restoring_later_trashed_spam_keeps_its_channel(self):
        helper = User.objects.create_user(username='helper', password='pw')
        case = InfectionCase.objects.create(owner=helper, username='a')
        self._apply()
        self.spam.refresh_from_db()
        restore_uploaded_log(self.spam)
        self.spam.refresh_from_db()
        self.assertIsNone(self.spam.recipient_user)
        self.assertFalse(InfectionCaseLog.objects.filter(case=case).exists())

    def test_analysis_of_spam_never_writes_a_stats_row(self):
        self._apply()
        self.spam.refresh_from_db()
        update_uploaded_log_stat_snapshot(self.spam, {'summary': {}})
        self.assertFalse(UploadedLogStat.objects.filter(source_id=self.spam.pk).exists())


class SpamStatsTests(TestCase):
    def setUp(self):
        _make_moderator()
        self.client.login(username='mod', password='pw')

    def test_stats_summarize_hits(self):
        rule = _rule(content_pattern='casino')
        gone = _rule(name='gone', content_pattern='lottery')
        now = timezone.now()
        SpamFilterHit.objects.create(rule=rule, rule_name='casino', forum_username='spammer', content_length=50)
        SpamFilterHit.objects.create(
            rule=rule, rule_name='casino', forum_username='spammer', content_length=5000, restored_at=now,
        )
        SpamFilterHit.objects.create(
            rule=gone, rule_name='gone', source=SpamFilterHit.SOURCE_RETROACTIVE, content_length=200_000,
        )
        gone.delete()

        spam = self.client.get(reverse('spam_stats')).context['spam']
        self.assertEqual((spam['caught'], spam['at_upload'], spam['retroactive'], spam['restored']), (3, 2, 1, 1))
        self.assertEqual(spam['false_positive_percent'], 33.3)
        self.assertEqual(spam['upload_share_percent'], 100.0)
        UploadedLogStat.objects.create(source_id=999, created_at=timezone.now())
        spam = self.client.get(reverse('spam_stats')).context['spam']
        # One upload still spam (the restored one is a kept upload now), one kept upload.
        self.assertEqual(spam['upload_share_percent'], 50.0)
        rows = {row['label']: row for row in spam['rules']}
        self.assertEqual(rows['casino']['hits'], 2)
        self.assertEqual(rows['casino']['false_positive_percent'], 50.0)
        self.assertEqual(rows['gone (deleted)']['hits'], 1)
        self.assertIsNone(rows['gone (deleted)']['rule_id'])
        self.assertEqual([b['count'] for b in spam['lengths']], [1, 0, 1, 0, 1])
        self.assertEqual(spam['usernames'], [{'name': 'spammer', 'count': 2}])
        labels = [s['label'] for s in spam['series']['series']]
        self.assertEqual(labels, ['casino', 'gone (deleted)', 'restored (false positives)'])
        self.assertEqual(sum(spam['series']['series'][0]['data']), 2)

    def test_latest_caught_logs_with_content(self):
        for index in range(25):
            SpamFilterHit.objects.create(
                rule_name='r', upload_id_text=f'log-{index}', content_excerpt=f'spam text {index}',
                content_length=2000 if index == 24 else 11,
            )
        response = self.client.get(reverse('spam_stats'))
        recent = response.context['spam']['recent']
        self.assertEqual(len(recent), 20)
        self.assertEqual(recent[0]['upload_id_text'], 'log-24')
        self.assertTrue(recent[0]['truncated'])
        self.assertFalse(recent[1]['truncated'])
        self.assertEqual(recent[0]['rule_label'], 'r (deleted)')
        self.assertFalse(recent[0]['log_exists'])
        self.assertContains(response, 'spam text 24')
        self.assertNotContains(response, 'spam text 4<')

    def test_date_range_filters_hits(self):
        hit = SpamFilterHit.objects.create(rule_name='old')
        SpamFilterHit.objects.filter(pk=hit.pk).update(created_at=timezone.now() - timedelta(days=60))
        SpamFilterHit.objects.create(rule_name='new')
        spam = self.client.get(reverse('spam_stats')).context['spam']
        self.assertEqual(spam['caught'], 1)


class SpamRuleDeletedDuringUploadTests(TransactionTestCase):
    def test_upload_is_kept_when_the_rule_vanishes(self):
        cache.clear()
        rule = _rule(content_pattern='casino')
        gone = SpamFilterRule.objects.get(pk=rule.pk)
        rule.delete()
        with mock.patch.object(spam_filter, 'match_rule', return_value=gone):
            response = _upload(self.client)
        self.assertEqual(response.status_code, 302)
        log = UploadedLog.objects.get()
        self.assertIsNone(log.deleted_at)
        self.assertFalse(log.is_spam)
        self.assertFalse(SpamFilterHit.objects.exists())


class SpamRuleDeletedDuringApplyTests(TransactionTestCase):
    def test_nothing_is_trashed_when_a_rule_vanishes(self):
        rule = _rule(content_pattern='casino')
        log = UploadedLog.objects.create(forum_username='a', original_filename='a.txt', content=SPAM_TEXT)
        gone = SpamFilterRule.objects.get(pk=rule.pk)
        rule.delete()
        with mock.patch.object(spam_filter, '_compiled_rules', return_value=[spam_filter.CompiledRule(gone)]):
            self.assertIsNone(spam_filter.trash_as_spam())
        log.refresh_from_db()
        self.assertIsNone(log.deleted_at)
        self.assertFalse(log.is_spam)
        self.assertFalse(SpamFilterHit.objects.exists())
