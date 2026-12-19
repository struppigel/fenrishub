"""A helper a superuser forced into their private rule set (training mode)
sees no other helper's rules and no verdicts of another rule set."""
import io
import json
import zipfile

from django.core.cache import cache
from django.template.loader import render_to_string
from django.test import RequestFactory, TestCase
from django.urls import reverse

from ..analyzer import invalidate_rule_buckets_cache
from ..case_correlations import SCOPE_CASE, SCOPE_USER, correlation_scope_key, related_upload_ids
from ..models import (
    ApiToken,
    ClassificationRule,
    Fact,
    FactRule,
    Fixlist,
    InfectionCase,
    InfectionCaseLog,
    InfectionCaseNote,
    RuleTag,
    SiteConfig,
    UploadedLog,
    UploadedLogAnalysis,
    UserProfile,
)
from ..rule_sets import (
    can_see_upload,
    counts_visible_to,
    is_restricted_key,
    is_rule_restricted,
    set_forced_private,
    visible_uploads,
)
from ..tagging import found_tags_by_upload
from ..views.fixlists import _resolve_save_time_placeholders
from .factories import make_rule, make_superuser, make_uploaded_log, make_user

SHARED_LINE = 'TEAM-ONLY-MALWARE-LINE'


class ForcedPrivateTestBase(TestCase):
    def setUp(self):
        cache.clear()
        self.mentor = make_user('mentor')
        UserProfile.objects.create(user=self.mentor, rule_set_mode='shared')
        self.shared_rule = make_rule(SHARED_LINE, owner=self.mentor, description='team secret description')
        self.trainee = make_user('trainee')
        self.profile = UserProfile.objects.create(user=self.trainee)
        set_forced_private(self.profile, True)
        invalidate_rule_buckets_cache()
        self.client.login(username='trainee', password='password123')

    def post_json(self, name, payload):
        return self.client.post(reverse(name), data=json.dumps(payload), content_type='application/json')


class ForcingTests(ForcedPrivateTestBase):
    def test_forcing_makes_the_mode_private_and_restricts(self):
        self.profile.refresh_from_db()
        self.assertEqual(self.profile.rule_set_mode, 'private')
        self.assertTrue(is_rule_restricted(self.trainee))
        self.assertTrue(is_restricted_key(f'private:{self.trainee.id}'))
        self.assertFalse(is_restricted_key(f'private:{self.mentor.id}'))
        self.assertFalse(is_restricted_key('shared'))

    def test_saving_a_forced_profile_keeps_it_private(self):
        self.profile.rule_set_mode = 'shared'
        self.profile.save(update_fields=['rule_set_mode'])
        self.profile.refresh_from_db()
        self.assertEqual(self.profile.rule_set_mode, 'private')

    def test_profile_page_cannot_switch_back_to_shared(self):
        response = self.client.post(reverse('profile'), {'rule_set_mode': 'shared'})
        self.assertEqual(response.status_code, 302)
        self.profile.refresh_from_db()
        self.assertEqual(self.profile.rule_set_mode, 'private')
        page = self.client.get(reverse('profile'))
        self.assertContains(page, 'Set by an administrator')

    def test_released_helper_can_switch_again(self):
        set_forced_private(self.profile, False)
        self.assertFalse(is_rule_restricted(self.trainee))
        self.client.post(reverse('profile'), {'rule_set_mode': 'shared'})
        self.profile.refresh_from_db()
        self.assertEqual(self.profile.rule_set_mode, 'shared')

    def test_superuser_is_never_restricted(self):
        admin = make_superuser()
        UserProfile.objects.create(user=admin, force_private_rule_set=True)
        self.assertFalse(is_rule_restricted(admin))


class AdminTests(ForcedPrivateTestBase):
    def test_staff_who_is_not_superuser_cannot_open_profiles_admin(self):
        make_user('staffer', is_staff=True)
        self.client.login(username='staffer', password='password123')
        response = self.client.get(reverse('admin:fixlist_userprofile_changelist'))
        self.assertEqual(response.status_code, 403)

    def test_superuser_forces_a_helper_from_the_admin(self):
        helper = make_user('helper')
        profile = UserProfile.objects.create(user=helper, rule_set_mode='shared')
        make_superuser()
        self.client.login(username='admin', password='password123')
        response = self.client.post(reverse('admin:fixlist_userprofile_changelist'), {
            'action': 'force_private_rule_set_action',
            '_selected_action': [profile.pk],
        })
        self.assertEqual(response.status_code, 302)
        profile.refresh_from_db()
        self.assertTrue(profile.force_private_rule_set)
        self.assertEqual(profile.rule_set_mode, 'private')


class RuleContentHiddenTests(ForcedPrivateTestBase):
    def test_rules_page_all_tab_shows_only_own_rules(self):
        own = make_rule('TRAINEE-OWN-LINE', owner=self.trainee)
        response = self.client.get(reverse('rules'), {'filter': 'all'})
        rule_ids = {item.pk for item in response.context['page_obj'] if isinstance(item, ClassificationRule)}
        self.assertEqual(rule_ids, {own.pk})
        self.assertNotContains(response, 'filter=others')

    def test_rules_page_id_and_line_search_skip_other_rules(self):
        by_id = self.client.get(reverse('rules'), {'q': str(self.shared_rule.pk), 'search_mode': 'id'})
        self.assertEqual(list(by_id.context['page_obj']), [])
        by_line = self.client.get(reverse('rules'), {'q': SHARED_LINE, 'search_mode': 'line', 'filter': 'all'})
        self.assertEqual(list(by_line.context['page_obj']), [])

    def test_line_inspector_uses_own_rule_set(self):
        response = self.post_json('analyze_line_details_api', {'line': SHARED_LINE})
        inspection = response.json()['inspection']
        self.assertEqual(inspection['matches'], [])
        self.assertNotContains(response, 'team secret description')

    def test_conflict_preview_lists_no_shared_rules(self):
        response = self.post_json('preview_pending_rule_changes_api', {'pending_changes': [{
            'id': '1', 'line': SHARED_LINE, 'original_status': '?',
            'new_status': ClassificationRule.STATUS_CLEAN, 'order': 1,
        }]})
        self.assertEqual(response.status_code, 200)
        self.assertNotContains(response, 'team secret description')
        self.assertEqual(response.json()['summary']['override_conflicts'], 0)

    def test_tag_preview_scans_only_own_rules(self):
        response = self.post_json('rule_tag_preview_api', {'pattern': 'team secret'})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()['counts']['new'], 0)

    def test_fact_editor_hides_other_fact_rules(self):
        fact = Fact.objects.create(name='team_fact')
        FactRule.objects.create(
            fact=fact, owner=self.mentor, match_type=FactRule.MATCH_SUBSTRING, source_text='MENTOR-FACT-TEXT',
        )
        response = self.client.get(reverse('fact_edit', args=[fact.pk]))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.context['fact_rules'], [])

    def test_no_api_token_can_be_created_or_used(self):
        response = self.client.post(reverse('api_tokens'), {'action': 'create', 'name': 'laptop'})
        self.assertContains(response, 'API tokens are off')
        self.assertFalse(ApiToken.objects.filter(user=self.trainee).exists())

        config = SiteConfig.get_solo()
        config.api_enabled = True
        config.save()
        set_forced_private(self.profile, False)
        _token, raw = ApiToken.issue(self.trainee, 'laptop')
        set_forced_private(self.profile, True)
        response = self.client.get(reverse('api_v1_rules'), secure=True, HTTP_AUTHORIZATION=f'Bearer {raw}')
        self.assertEqual(response.status_code, 403)


class VerdictsHiddenTests(ForcedPrivateTestBase):
    def setUp(self):
        super().setUp()
        # Unassigned: analysed and counted with the shared rules.
        self.log = make_uploaded_log('team-log', content=SHARED_LINE, log_type='FRST')
        self.log.recalculate_analysis_stats()
        self.log.refresh_from_db()
        self.assertEqual(self.log.count_malware, 1)

    def _chips(self, user):
        request = RequestFactory().get('/')
        request.user = user
        return render_to_string('partials/upload_stat_chips.html', {'uploaded_log': self.log, 'request': request})

    def test_status_chips_of_unassigned_log_are_hidden(self):
        self.assertFalse(counts_visible_to(self.log, self.trainee))
        self.assertNotIn('B 1', self._chips(self.trainee))
        self.assertIn('B 1', self._chips(self.mentor))

    def test_chips_of_own_assigned_log_are_shown(self):
        self.log.recipient_user = self.trainee
        self.log.save(update_fields=['recipient_user'])
        self.assertTrue(counts_visible_to(self.log, self.trainee))

    def test_tag_search_never_falls_back_to_shared_analysis(self):
        tag = RuleTag.objects.create(name='TeamTag')
        self.shared_rule.tags.add(tag)
        self.assertTrue(UploadedLogAnalysis.objects.filter(upload=self.log, rule_set_key='shared').exists())
        mentor_private = make_user('loner')
        UserProfile.objects.create(user=mentor_private, rule_set_mode='private')
        # A plain private helper still gets the shared fallback...
        found = found_tags_by_upload([self.log.pk], f'private:{mentor_private.id}')
        self.assertEqual([t['name'] for t in found[self.log.pk]], ['TeamTag'])
        # ...a forced one does not.
        found = found_tags_by_upload([self.log.pk], f'private:{self.trainee.id}')
        self.assertEqual(found[self.log.pk], [])


class PlainPrivateInspectorTests(TestCase):
    """The inspector bug fix for every private helper, forced or not."""

    def test_private_helper_inspector_uses_own_rules(self):
        mentor = make_user('mentor')
        UserProfile.objects.create(user=mentor, rule_set_mode='shared')
        make_rule(SHARED_LINE, owner=mentor)
        helper = make_user('helper')
        UserProfile.objects.create(user=helper, rule_set_mode='private')
        own = make_rule(SHARED_LINE, owner=helper, status=ClassificationRule.STATUS_CLEAN)
        self.client.login(username='helper', password='password123')
        response = self.client.post(
            reverse('analyze_line_details_api'), data=json.dumps({'line': SHARED_LINE}),
            content_type='application/json',
        )
        matches = response.json()['inspection']['matches']
        self.assertEqual([m['id'] for m in matches], [own.pk])



class ForcedLogVisibilityTests(ForcedPrivateTestBase):
    """A forced helper sees only the logs assigned to them: not other
    helpers' logs and not unassigned ones."""

    def setUp(self):
        super().setUp()
        self.own = make_uploaded_log('own-log', recipient_user=self.trainee, forum_username='victim',
                                     content='SEARCHME own')
        self.own_too = make_uploaded_log('own-log-two', recipient_user=self.trainee, forum_username='victim',
                                         content='SEARCHME own two')
        self.mentors = make_uploaded_log('mentor-log', recipient_user=self.mentor, forum_username='victim',
                                         content='SEARCHME mentor')
        self.unassigned = make_uploaded_log('general-log', forum_username='victim', content='SEARCHME general')
        self.hidden = [self.mentors, self.unassigned]

    def listed(self, **params):
        response = self.client.get(reverse('uploaded_logs'), params)
        self.assertEqual(response.status_code, 200)
        return response, {log.upload_id for log in response.context['uploads']}

    def test_helpers_see_only_own_logs(self):
        self.assertEqual(set(visible_uploads(self.trainee)), {self.own, self.own_too})
        self.assertTrue(can_see_upload(self.trainee, self.own))
        self.assertFalse(can_see_upload(self.trainee, self.mentors))
        self.assertFalse(can_see_upload(self.trainee, self.unassigned))
        self.assertEqual(visible_uploads(self.mentor).count(), 4)

    def test_uploads_list_shows_only_own_channel(self):
        for channel in ('all', 'unassigned', 'mentor', 'mine', ''):
            response, ids = self.listed(channel=channel)
            self.assertEqual(ids, {'own-log', 'own-log-two'}, channel)
            self.assertEqual(response.context['channel_users'], [])
            self.assertNotContains(response, 'name="channel"')

    def test_all_channels_profile_default_is_ignored(self):
        self.profile.uploads_all_channels_default = True
        self.profile.save()
        _response, ids = self.listed()
        self.assertEqual(ids, {'own-log', 'own-log-two'})

    def test_trash_lists_only_own_logs(self):
        UploadedLog.objects.filter(pk__in=[self.own.pk, self.mentors.pk, self.unassigned.pk]).move_to_trash()
        response = self.client.get(reverse('uploads_trash'), {'channel': 'all'})
        self.assertEqual({log.upload_id for log in response.context['uploads']}, {'own-log'})

    def test_log_pages_of_hidden_logs_are_not_found(self):
        for log in self.hidden:
            for url in (
                reverse('view_uploaded_log', args=[log.upload_id]),
                reverse('uploaded_log_related', args=[log.upload_id]),
                reverse('download_uploaded_log', args=[log.upload_id]),
                reverse('uploaded_log_content_api', args=[log.upload_id]),
                reverse('uploaded_log_cached_analysis_api', args=[log.upload_id]),
                reverse('diff_uploaded_logs', args=[self.own.upload_id, log.upload_id]),
            ):
                self.assertEqual(self.client.get(url).status_code, 404, url)
        self.assertEqual(self.client.get(reverse('view_uploaded_log', args=['own-log'])).status_code, 200)
        self.assertEqual(self.client.get(reverse('download_uploaded_log', args=['own-log'])).status_code, 200)

    def test_case_correlations_of_hidden_log_are_empty(self):
        response = self.client.get(reverse('case_correlations_api'), {'upload_id': self.mentors.upload_id})
        self.assertEqual(response.json()['correlations'], {})

    def test_copy_and_assign_of_hidden_logs_do_nothing(self):
        before = UploadedLog.objects.count()
        response = self.client.post(reverse('uploaded_logs'), {'action': 'copy_to_me', 'upload_id': 'mentor-log'})
        self.assertEqual(response.status_code, 404)
        response = self.client.post(reverse('uploaded_logs'), {'action': 'assign_to_me', 'upload_id': 'general-log'})
        self.assertEqual(response.status_code, 404)
        self.assertEqual(UploadedLog.objects.count(), before)
        self.unassigned.refresh_from_db()
        self.assertIsNone(self.unassigned.recipient_user_id)

    def test_bulk_delete_of_hidden_log_does_nothing(self):
        self.client.post(reverse('uploaded_logs'), {
            'action': 'delete_selected', 'selected_upload_ids': ['mentor-log'],
        })
        self.mentors.refresh_from_db()
        self.assertIsNone(self.mentors.deleted_at)

    def test_log_search_finds_only_own_logs(self):
        response = self.client.get(reverse('log_search'), {'q': 'SEARCHME'})
        self.assertEqual({row['log'].upload_id for row in response.context['results']}, {'own-log', 'own-log-two'})
        response = self.client.get(reverse('log_search_download'), {'selected_upload_ids': ['mentor-log']})
        self.assertEqual(response.status_code, 302)

    def test_related_logs_are_only_own_logs(self):
        ids, scope, _name = related_upload_ids(self.own, self.trainee)
        self.assertEqual((ids, scope), ([self.own_too.pk], SCOPE_USER))
        response = self.client.get(reverse('uploaded_log_related', args=['own-log']))
        self.assertEqual([log.upload_id for log in response.context['logs']], ['own-log-two'])
        # The forum-user scope's cache row is the forced helper's own.
        self.assertEqual(correlation_scope_key(SCOPE_USER, self.trainee), f'user:{self.trainee.pk}')
        self.assertEqual(correlation_scope_key(SCOPE_USER, self.mentor), 'user')
        # So is the case scope's: rows stored before the helper was forced are never served.
        self.assertEqual(correlation_scope_key(SCOPE_CASE, self.trainee), f'case:{self.trainee.pk}:own')
        self.assertEqual(correlation_scope_key(SCOPE_CASE, self.mentor), f'case:{self.mentor.pk}')

    def test_own_log_cannot_be_unassigned(self):
        for url in (reverse('uploaded_logs'), reverse('view_uploaded_log', args=['own-log'])):
            self.client.post(url, {'action': 'unassign_to_general', 'upload_id': 'own-log'})
            self.own.refresh_from_db()
            self.assertEqual(self.own.recipient_user_id, self.trainee.pk, url)
        page = self.client.get(reverse('view_uploaded_log', args=['own-log']))
        self.assertNotContains(page, 'value="unassign_to_general"')
        self.assertNotContains(self.client.get(reverse('uploaded_logs')), 'value="unassign_to_general"')

    def test_frst_path_is_not_read_from_a_hidden_source_log(self):
        self.mentors.content = 'Running from C:\\Users\\victim\\Desktop\nmore'
        self.mentors.save(update_fields=['content'])
        fixlist = Fixlist.objects.create(
            owner=self.trainee, username='victim', content='x', source_uploaded_log=self.mentors,
            response='run it from {FRSTPATH}',
        )
        request = RequestFactory().get('/')
        request.user = self.trainee
        _resolve_save_time_placeholders(request, fixlist)
        self.assertIn('{FRSTPATH}', fixlist.response)

    def test_own_case_shows_only_own_logs(self):
        case = InfectionCase.objects.create(owner=self.trainee, username='victim', auto_assign_new_items=False)
        InfectionCaseLog.objects.create(case=case, uploaded_log=self.own)
        InfectionCaseLog.objects.create(case=case, uploaded_log=self.mentors)
        response = self.client.get(reverse('view_infection_case', args=[case.case_id]))
        shown = {item['uploaded_log'].upload_id for item in response.context['timeline_items']
                 if item['item_type'] == 'log'}
        self.assertEqual(shown, {'own-log'})
        response = self.client.get(reverse('infection_case_download_logs', args=[case.case_id]))
        names = zipfile.ZipFile(io.BytesIO(response.content)).namelist()
        self.assertEqual(len(names), 1)
        self.assertNotIn('mentor', ''.join(names))

    def test_notes_on_hidden_logs_are_hidden(self):
        case = InfectionCase.objects.create(owner=self.trainee, username='victim', auto_assign_new_items=False)
        InfectionCaseLog.objects.create(case=case, uploaded_log=self.own)
        hidden_link = InfectionCaseLog.objects.create(case=case, uploaded_log=self.mentors)
        note = InfectionCaseNote.objects.create(case=case, anchor_log=hidden_link, content='MINER-IN-TASKS')
        InfectionCaseNote.objects.create(case=case, anchor_note=note, content='REPLY-TO-HIDDEN')
        InfectionCaseNote.objects.create(case=case, content='FREE-NOTE')
        response = self.client.get(reverse('view_infection_case', args=[case.case_id]))
        self.assertNotContains(response, 'MINER-IN-TASKS')
        self.assertNotContains(response, 'REPLY-TO-HIDDEN')
        self.assertContains(response, 'FREE-NOTE')

    def test_other_helpers_cases_are_not_found(self):
        case = InfectionCase.objects.create(owner=self.mentor, username='victim', auto_assign_new_items=False)
        self.assertEqual(self.client.get(reverse('view_infection_case', args=[case.case_id])).status_code, 404)
        url = reverse('infection_case_download_logs', args=[case.case_id])
        self.assertEqual(self.client.get(url).status_code, 404)

    def test_fixlist_hides_a_hidden_source_log(self):
        fixlist = Fixlist.objects.create(
            owner=self.mentor, username='victim', content='x', source_uploaded_log=self.mentors,
        )
        response = self.client.get(reverse('view_fixlist', args=[fixlist.pk]))
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(response.context['source_uploaded_log'])
        self.assertNotContains(response, 'mentor-log')

    def test_plain_private_helper_still_sees_every_log(self):
        loner = make_user('loner')
        UserProfile.objects.create(user=loner, rule_set_mode='private')
        self.client.login(username='loner', password='password123')
        _response, ids = self.listed(channel='all')
        self.assertEqual(ids, {'own-log', 'own-log-two', 'mentor-log', 'general-log'})
        self.assertEqual(self.client.get(reverse('view_uploaded_log', args=['mentor-log'])).status_code, 200)
        response = self.client.get(reverse('log_search'), {'q': 'SEARCHME'})
        self.assertEqual(len(response.context['results']), 4)
