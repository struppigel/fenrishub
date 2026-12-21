"""A helper can turn rule statuses off for themselves (training). Only what they
are shown changes: the shared rule set and everything counted from it do not."""

import json

from django.core.cache import cache
from django.test import TestCase
from django.urls import reverse

from ..analyzer import (
    _get_cached_rule_buckets, _rule_buckets_cache, analyze_log_text, inspect_line_matches, invalidate_rule_buckets_cache,
)
from ..correlations.forward import _fresh_payload, _signature
from ..models import (
    Fact, FactRule, RuleCondition, RuleTag, UploadedLog, UploadedLogAnalysis, UploadedLogStat, UserProfile,
)
from ..rule_sets import (
    is_restricted_key, normalize_off_statuses, parse_rule_set_key, resolve_effective_rule_set_key,
    resolve_user_rule_set_key, resolve_viewer_rule_set_key, rule_set_label, set_forced_private, split_viewer_key,
)
from ..rule_usage import rule_log_counts
from ..tagging import found_tags_by_upload, logs_with_tags
from ..views.log_search import _first_tagged_hit
from .factories import make_rule, make_uploaded_log, make_user

BAD = 'HKLM\\...\\Run: [evil] => C:\\evil.exe'
WARN = 'some warning line'
GOOD = 'some clean line'
HEADER = 'Scan result of Farbar Recovery Scan Tool (FRST) (x64) Version: 01-11-2026'
CONTENT = f'{HEADER}\n{BAD}\n{WARN}\n{GOOD}\nnothing known\n'


class OffStatusesBase(TestCase):
    def setUp(self):
        cache.clear()
        invalidate_rule_buckets_cache()
        self.mentor = make_user('mentor')
        self.trainee = make_user('trainee')
        self.profile = UserProfile.objects.create(user=self.trainee)
        self.bad = make_rule('evil', match_type='substring', status='B', owner=self.mentor, priority=12)
        self.fallback = make_rule('Run:', match_type='substring', status='I', owner=self.mentor, priority=5)
        self.warn = make_rule(WARN, status='!', owner=self.mentor)
        self.good = make_rule(GOOD, status='C', owner=self.mentor)
        self.tag = RuleTag.objects.create(name='stealer')
        self.bad.tags.add(self.tag)
        self.log = make_uploaded_log('the-log', content=CONTENT, log_type='FRST')
        self.log.recalculate_analysis_stats()

    def turn_off(self, codes):
        UserProfile.objects.filter(pk=self.profile.pk).update(off_rule_statuses=codes)
        self.trainee = type(self.trainee).objects.get(pk=self.trainee.pk)
        self.client.force_login(self.trainee)

    def statuses(self, payload):
        return {line['line']: line['dominant_status'] for line in payload['lines']}

    def analyze(self):
        return self.client.post(
            reverse('analyze_log_api'), data=json.dumps({'log': CONTENT, 'upload_id': 'the-log'}),
            content_type='application/json',
        ).json()


class KeyTests(OffStatusesBase):
    def test_viewer_key(self):
        self.turn_off('B!')
        self.assertEqual(resolve_viewer_rule_set_key(self.trainee), 'shared|off=B!')
        self.assertEqual(resolve_user_rule_set_key(self.trainee), 'shared')
        self.assertEqual(split_viewer_key('private:5|off=B!'), ('private:5', frozenset('B!')))
        self.assertEqual(parse_rule_set_key('private:5|off=B!'), ('private', 5))
        self.assertEqual(rule_set_label('shared|off=B'), 'shared')
        self.assertEqual(rule_set_label('private:5|off=B'), 'private')
        self.assertEqual(resolve_viewer_rule_set_key(None), 'shared')
        self.assertEqual(resolve_viewer_rule_set_key(self.mentor), 'shared')

    def test_only_known_statuses_but_unknown(self):
        self.assertEqual(normalize_off_statuses(['!', 'x', '?', 'B', 'B']), 'B!')

    def test_a_forced_helper_stays_restricted(self):
        set_forced_private(self.profile, True)
        self.turn_off('B')
        key = resolve_viewer_rule_set_key(self.trainee)
        self.assertEqual(key, f'private:{self.trainee.pk}|off=B')
        self.assertTrue(is_restricted_key(key))


class MatchingTests(OffStatusesBase):
    def test_the_next_priority_decides(self):
        self.assertEqual(self.statuses(analyze_log_text(CONTENT, 'shared|off=B!', 'FRST')), {
            HEADER: '?', BAD: 'I', WARN: '?', GOOD: 'C', 'nothing known': '?',
        })

    def test_whole_log_block_and_conditional_rules(self):
        fact = Fact.objects.create(name='clean seen')
        FactRule.objects.create(fact=fact, source_text=GOOD, match_type='exact', owner=self.mentor)
        conditional = make_rule('nothing known', status='B', owner=self.mentor, condition_key='x')
        RuleCondition.objects.create(rule=conditional, fact=fact)
        make_rule('clean seen here', status='A', match_type='regex', owner=self.mentor)
        make_rule('some clean', status='A', match_type='regex', whole_log=True, owner=self.mentor, description='whole')
        make_rule('some clean', status='P', match_type='substring', match_unit='block', priority=20, owner=self.mentor)
        shared = analyze_log_text(CONTENT, 'shared', 'FRST')
        self.assertEqual(self.statuses(shared)['nothing known'], 'B')
        self.assertEqual(self.statuses(shared)[GOOD], 'P')
        self.assertIn('whole', [warning['message'] for warning in shared['warnings']])

        filtered = analyze_log_text(CONTENT, 'shared|off=BPA', 'FRST')
        self.assertEqual(self.statuses(filtered)['nothing known'], '?')
        self.assertEqual(self.statuses(filtered)[GOOD], 'C')
        self.assertNotIn('whole', [warning['message'] for warning in filtered['warnings']])
        self.assertEqual(filtered['wholelog_rule_ids'], [])
        # The rule set the others use is not changed by it.
        self.assertEqual(analyze_log_text(CONTENT, 'shared', 'FRST'), shared)

    def test_the_cached_rule_set_is_shared_and_left_alone(self):
        plain = _get_cached_rule_buckets('shared', 'FRST')
        keys = set(_rule_buckets_cache)
        filtered = _get_cached_rule_buckets('shared|off=B', 'FRST')
        self.assertEqual(filtered['__off_statuses'], frozenset('B'))
        self.assertNotIn('__off_statuses', plain)
        self.assertIs(_get_cached_rule_buckets('shared', 'FRST'), plain)
        self.assertEqual(set(_rule_buckets_cache), keys)

    def test_line_inspector(self):
        found = inspect_line_matches(BAD, rule_set_key='shared|off=B')
        self.assertEqual([match['id'] for match in found['matches']], [self.fallback.pk])
        self.assertEqual(found['shadowed_matches'], [])


class SharedStaysTheSameTests(OffStatusesBase):
    def snapshot(self):
        self.log.refresh_from_db()
        return {
            'counts': self.log.status_counts(),
            'updated_at': self.log.updated_at,
            'analyses': list(UploadedLogAnalysis.objects.exclude(rule_set_key__contains='|off=').order_by('pk').values(
                'pk', 'rule_set_key', 'payload', 'line_tags', 'tag_summary', 'updated_at',
            )),
            'stats': list(UploadedLogStat.objects.order_by('pk').values()),
            'usage': rule_log_counts([self.bad, self.fallback, self.warn, self.good]),
            'signature': _signature(self.log, [], '', ''),
            'payload': _fresh_payload(self.log),
        }

    def test_nothing_shared_changes_when_a_trainee_works(self):
        before = self.snapshot()
        self.turn_off('B!')
        self.assertEqual(self.statuses(self.analyze())[BAD], 'I')
        cached = self.client.get(reverse('uploaded_log_cached_analysis_api', args=['the-log'])).json()
        self.assertEqual(self.statuses(cached['payload'])[WARN], '?')
        for url in (reverse('view_uploaded_log', args=['the-log']), reverse('uploaded_logs') + '?channel=all',
                    reverse('log_analyzer')):
            self.assertEqual(self.client.get(url).status_code, 200)
        self.assertTrue(UploadedLogAnalysis.objects.filter(rule_set_key='shared|off=B!').exists())
        self.assertEqual(self.snapshot(), before)

    def test_turning_off_through_the_profile_touches_nothing_shared(self):
        before = self.snapshot()
        self.client.force_login(self.trainee)
        self.client.post(reverse('profile'), {
            'rule_set_mode': 'shared', 'rule_statuses_shown': '1', 'rule_statuses': ['P', 'C'],
        })
        self.assertEqual(self.snapshot(), before)

    def test_the_recipients_setting_does_not_change_the_logs_counts(self):
        self.turn_off('B')
        UploadedLog.objects.filter(pk=self.log.pk).update(recipient_user=self.trainee)
        log = UploadedLog.objects.get(pk=self.log.pk)
        log.recalculate_analysis_stats()
        self.assertEqual(log.count_malware, 1)
        self.assertEqual(resolve_effective_rule_set_key(log), 'shared')

    def test_a_trainees_own_rules_still_count_for_everyone(self):
        self.turn_off('B')
        make_rule('nothing known', status='B', owner=self.trainee)
        self.assertEqual(self.statuses(analyze_log_text(CONTENT, 'shared', 'FRST'))['nothing known'], 'B')

    def test_other_viewers_see_every_status(self):
        self.turn_off('B!')
        self.analyze()
        self.client.force_login(self.mentor)
        self.assertEqual(self.statuses(self.analyze())[BAD], 'B')
        page = self.client.get(reverse('uploaded_logs') + '?channel=all')
        self.assertContains(page, '<span class="stat-b">B 1</span>')


class ShownPagesTests(OffStatusesBase):
    def test_log_page(self):
        self.turn_off('B!')
        self.client.get(reverse('view_uploaded_log', args=['the-log']))    # makes the analysis
        page = self.client.get(reverse('view_uploaded_log', args=['the-log']))
        highlight = page.context['highlight']
        self.assertEqual(highlight.summary_title, 'shared rules without B !')
        stats = {stat.label: stat.value for stat in highlight.stats}
        self.assertNotIn('B', stats)
        self.assertNotIn('!', stats)
        self.assertEqual((stats['I'], stats['C'], stats['?']), ('1', '1', '3'))
        self.assertNotContains(page, 'stealer')

    def test_log_page_is_refreshed_again_after_a_rescan(self):
        self.turn_off('B!')
        url = reverse('view_uploaded_log', args=['the-log'])
        self.client.get(url)
        filtered = UploadedLogAnalysis.objects.filter(rule_set_key='shared|off=B!')
        self.assertTrue(filtered.exists())
        self.log.recalculate_analysis_stats()
        self.assertFalse(filtered.exists())
        self.client.get(url)
        self.assertTrue(filtered.exists())

    def test_uploads_list_chips_and_tags(self):
        self.client.force_login(self.mentor)
        url = reverse('uploaded_logs') + '?channel=all'
        page = self.client.get(url)
        self.assertContains(page, 'stealer')
        self.assertContains(page, '<span class="stat-u">? 2</span>')
        self.assertContains(page, '60% known')
        self.turn_off('B!')
        page = self.client.get(url)
        self.assertNotContains(page, 'stealer')
        self.assertNotContains(page, 'B 1</span>')
        self.assertContains(page, '<span class="stat-u">? 4</span>')
        self.assertContains(page, '20% known')

    def test_tag_search(self):
        logs = UploadedLog.objects.all()
        self.assertEqual(logs_with_tags([self.tag.pk], 'shared', logs)[0], [self.log.pk])
        self.assertEqual(logs_with_tags([self.tag.pk], 'shared|off=!', logs)[0], [self.log.pk])
        self.assertEqual(logs_with_tags([self.tag.pk], 'shared|off=B', logs)[0], [])
        self.assertIsNotNone(_first_tagged_hit(self.log, [self.tag.pk], 'shared|off=!'))
        self.assertIsNone(_first_tagged_hit(self.log, [self.tag.pk], 'shared|off=B'))

    def test_tags_looking_for_a_status_that_is_off(self):
        RuleTag.objects.create(name='any malware', match_log_lines=True, match_pattern='evil', match_statuses=['B'])
        names = lambda key: [tag['name'] for tag in found_tags_by_upload([self.log.pk], key)[self.log.pk]]
        self.assertEqual(names('shared'), ['any malware', 'incomplete logs', 'stealer'])
        stored = UploadedLogAnalysis.objects.get(rule_set_key='shared').line_tags
        self.assertEqual(names('shared|off=B'), ['incomplete logs'])
        self.assertEqual(UploadedLogAnalysis.objects.get(rule_set_key='shared').line_tags, stored)

    def test_the_analyzer_says_what_is_off(self):
        self.turn_off('B!')
        self.assertContains(self.client.get(reverse('log_analyzer')), 'rules off: B !')
        self.client.force_login(self.mentor)
        self.assertNotContains(self.client.get(reverse('log_analyzer')), 'rules off:')


class ProfileSettingTests(OffStatusesBase):
    def save(self, **data):
        self.client.force_login(self.trainee)
        self.client.post(reverse('profile'), {'rule_set_mode': 'shared', **data})
        self.profile.refresh_from_db()
        return self.profile.off_rule_statuses

    def test_unticked_statuses_are_off_and_shown_unticked(self):
        on = ['P', 'C', 'A', 'G', 'S', 'I', 'J']
        self.assertEqual(self.save(rule_statuses_shown='1', rule_statuses=on), 'B!')
        choices = self.client.get(reverse('profile')).context['rule_status_choices']
        self.assertEqual({choice['code'] for choice in choices if not choice['on']}, {'B', '!'})
        self.assertEqual(self.save(rule_statuses_shown='1', rule_statuses=[*on, 'B', '!']), '')
        self.assertEqual(self.save(rule_statuses_shown='1'), 'BPCA!GSIJ')

    def test_a_form_without_the_boxes_changes_nothing(self):
        self.turn_off('B')
        self.assertEqual(self.save(), 'B')

    def test_a_forced_helper_can_use_it(self):
        set_forced_private(self.profile, True)
        self.assertEqual(self.save(rule_statuses_shown='1', rule_statuses=list('PCA!GSIJ')), 'B')

    def test_old_analyses_go_when_nobody_uses_them(self):
        other = UserProfile.objects.create(user=self.mentor, off_rule_statuses='B')
        self.turn_off('B')
        self.analyze()
        filtered = UploadedLogAnalysis.objects.filter(rule_set_key='shared|off=B')
        self.save(rule_statuses_shown='1', rule_statuses=list('PCA!GSI'))
        self.assertTrue(filtered.exists())
        self.save(rule_statuses_shown='1', rule_statuses=list('PCA!GSIJ'))
        other.delete()
        self.save(rule_statuses_shown='1', rule_statuses=list('BPCA!GSIJ'))
        self.assertFalse(filtered.exists())
        self.assertTrue(UploadedLogAnalysis.objects.filter(rule_set_key='shared').exists())

    def test_deleting_the_user_clears_their_analyses(self):
        self.turn_off('B')
        self.analyze()
        self.trainee.delete()
        self.assertEqual(
            list(UploadedLogAnalysis.objects.values_list('rule_set_key', flat=True)), ['shared'],
        )
