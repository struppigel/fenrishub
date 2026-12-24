"""Alerts of related logs on the analyzer page (fixlist/related_alerts.py)."""
from datetime import timedelta
from unittest import mock

from django.core.cache import cache
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from ..analyzer import ANALYSIS_PAYLOAD_FORMAT
from ..models import (
    ClassificationRule, InfectionCase, InfectionCaseLog, RuleTag, UploadedLog, UploadedLogAnalysis,
    UploadedLogMachineSignal, UserProfile,
)
from ..rule_sets import resolve_viewer_rule_set_key, set_forced_private
from .factories import make_rule, make_uploaded_log, make_user

ON_PC = 'Ran by Bob (administrator) on {} (Dell) (01-11-2026 10:00:00)\n'


def warning(message, code='alert_rule_1', title='Alert rule matched', details=(), **extra):
    return {'code': code, 'severity': 'warning', 'title': title, 'message': message, 'details': list(details), **extra}


class RelatedAlertsTestBase(TestCase):
    def setUp(self):
        cache.clear()
        self.user = make_user()
        self.client.force_login(self.user)

    def add(self, upload_id, log_type, *messages, minutes_ago=0, name='bob', key='shared', warnings=None, **extra):
        """A log whose cached analysis has an alert per message."""
        upload = make_uploaded_log(
            upload_id, log_type=log_type, content=extra.pop('content', f'text of {upload_id}'),
            forum_username=name, **extra,
        )
        UploadedLog.objects.filter(pk=upload.pk).update(created_at=timezone.now() - timedelta(minutes=minutes_ago))
        self.cache_warnings(upload, warnings or [warning(message) for message in messages], key)
        return upload

    def cache_warnings(self, upload, warnings, key='shared'):
        UploadedLogAnalysis.objects.create(
            upload=upload, rule_set_key=key, source_content_hash=upload.content_hash,
            payload={'format': ANALYSIS_PAYLOAD_FORMAT, 'log_type': upload.log_type, 'lines': [], 'summary': {},
                     'warnings': warnings},
        )

    def answer(self, upload_id='open-log'):
        response = self.client.get(reverse('related_alerts_api'), {'upload_id': upload_id})
        self.assertEqual(response.status_code, 200)
        return response.json()

    def messages(self, upload_id='open-log'):
        return [alert['message'] for alert in self.answer(upload_id)['alerts']]


class WhichLogsTests(RelatedAlertsTestBase):
    def test_same_forum_user_without_a_case(self):
        self.add('open-log', 'FRST', 'own')
        self.add('add-log', 'Addition', 'theirs', name='Bob')
        self.add('other-log', 'Addition', 'someone else', name='carol')
        answer = self.answer()
        self.assertFalse(answer['pending'])
        (alert,) = answer['alerts']
        self.assertEqual(alert['message'], 'theirs')
        self.assertEqual(alert['sources'], [{'upload_id': 'add-log', 'log_type': 'Addition'}])

    def test_a_case_goes_before_the_forum_user(self):
        opened = self.add('open-log', 'FRST')
        in_case = self.add('case-log', 'Addition', 'in the case', name='carol', minutes_ago=10)
        self.add('user-log', 'Addition', 'same user only')
        case = InfectionCase.objects.create(owner=self.user, username='x', auto_assign_new_items=False)
        for log in (opened, in_case):
            InfectionCaseLog.objects.create(case=case, uploaded_log=log)
        self.assertEqual(self.messages(), ['in the case'])

    def test_only_the_latest_log_of_each_type(self):
        self.add('open-log', 'FRST')
        self.add('add-old', 'Addition', 'old addition', minutes_ago=20)
        self.add('add-new', 'Addition', 'new addition', minutes_ago=10)
        self.add('spor-old', 'Spor', 'old spor', minutes_ago=9)
        self.add('spor-new', 'Spor', 'new spor', minutes_ago=5)
        self.assertEqual(self.messages(), ['new spor', 'new addition'])

    def test_a_latest_log_without_alerts_still_replaces_older_ones(self):
        self.add('open-log', 'FRST')
        self.add('add-old', 'Addition', 'fixed since', minutes_ago=20)
        self.add('add-new', 'Addition', minutes_ago=10)
        self.assertEqual(self.messages(), [])

    def test_logs_of_the_open_logs_own_type_are_ignored(self):
        types = {'frst': 'FRST', 'add': 'Addition', 'both': 'FRST&Addition', 'spor': 'Spor'}
        shown = {
            'frst': {'add', 'spor'}, 'add': {'frst', 'spor'}, 'both': {'spor'},
            # The newer merged log covers the older FRST and Addition logs.
            'spor': {'both'},
        }
        for age in (5, 60):
            for number, (short, log_type) in enumerate(types.items()):
                self.add(f'{short}-{age}', log_type, f'{short}-{age}', minutes_ago=age - number)
        for short, expected in shown.items():
            for age in (5, 60):
                with self.subTest(open=short, age=age):
                    self.assertEqual(set(self.messages(f'{short}-{age}')), {f'{other}-5' for other in expected})

    def test_a_newer_merged_log_covers_both_parts_for_other_types(self):
        self.add('open-log', 'Spor')
        self.add('frst-log', 'FRST', 'old frst', minutes_ago=20)
        self.add('both-log', 'FRST&Addition', 'merged', minutes_ago=10)
        self.add('add-log', 'Addition', 'newest addition', minutes_ago=5)
        self.assertEqual(self.messages(), ['newest addition', 'merged'])

    def test_another_machine_is_left_out_and_does_not_hide_an_older_log(self):
        logs = [
            self.add('open-log', 'FRST', content=ON_PC.format('PC-ONE') + 'a'),
            self.add('add-same', 'Addition', 'same machine', content=ON_PC.format('PC-ONE') + 'b', minutes_ago=20),
            self.add('add-other', 'Addition', 'other machine', content=ON_PC.format('PC-TWO') + 'c', minutes_ago=5),
        ]
        for log in logs:
            UploadedLogMachineSignal.rebuild_for(log)
        self.assertEqual(self.messages(), ['same machine'])

    def test_trashed_and_never_analyzed_logs_are_left_out(self):
        self.add('open-log', 'FRST')
        self.add('add-log', 'Addition', 'trashed', deleted_at=timezone.now())
        self.add('fix-log', 'Fixlog', 'fixlog')
        self.add('odd-log', 'Unknown', 'unknown')
        self.assertEqual(self.answer(), {'alerts': [], 'pending': False})


class AlertsTests(RelatedAlertsTestBase):
    def test_equal_alerts_are_merged_with_every_source(self):
        self.add('open-log', 'FRST')
        self.add('add-log', 'Addition', warnings=[warning('disk is dying', details=['a'])], minutes_ago=5)
        self.add('spor-log', 'Spor', warnings=[warning('disk is dying', details=['a', 'b'])])
        (alert,) = self.answer()['alerts']
        self.assertEqual([source['upload_id'] for source in alert['sources']], ['spor-log', 'add-log'])
        self.assertEqual(alert['details'], ['a', 'b'])

    def test_incomplete_log_warnings_stay_apart(self):
        incomplete = warning('appear incomplete', code='incomplete_logs', title='Incomplete logs detected')
        self.add('open-log', 'Spor')
        self.add('frst-log', 'FRST', warnings=[incomplete])
        self.add('add-log', 'Addition', warnings=[incomplete])
        alerts = self.answer()['alerts']
        self.assertEqual([len(alert['sources']) for alert in alerts], [1, 1])

    def test_tags_of_alert_rules_and_builtin_warnings(self):
        tag = RuleTag.objects.create(name='dying-disk')
        rule = make_rule('disk error', status=ClassificationRule.STATUS_ALERT)
        rule.tags.add(tag)
        builtin = RuleTag.objects.get(builtin_code='low_memory')
        self.add('open-log', 'FRST')
        self.add('add-log', 'Addition', warnings=[
            warning('few memory', code='low_memory', title='Low memory'),
            warning('disk is dying', rule_ids=[rule.pk]),
        ])
        by_message = {alert['message']: alert['tag_ids'] for alert in self.answer()['alerts']}
        self.assertIn(builtin.pk, by_message['few memory'])
        self.assertIn(tag.pk, by_message['disk is dying'])

    def test_missing_analysis_is_made_or_pending(self):
        self.add('open-log', 'FRST')
        make_rule('disk error', status=ClassificationRule.STATUS_ALERT, description='disk is dying')
        make_uploaded_log('add-log', log_type='Addition', content='disk error\n', forum_username='bob')
        with mock.patch('fixlist.related_alerts.schedule_cached_analysis_refresh') as schedule:
            self.assertEqual(self.answer(), {'alerts': [], 'pending': True})
        schedule.assert_called_once()
        # Under the test runner the background analysis runs at once.
        answer = self.answer()
        self.assertFalse(answer['pending'])
        self.assertIn('disk is dying', [alert['message'] for alert in answer['alerts']])


class AccessTests(RelatedAlertsTestBase):
    def test_login_is_required(self):
        self.client.logout()
        response = self.client.get(reverse('related_alerts_api'), {'upload_id': 'open-log'})
        self.assertEqual(response.status_code, 302)

    def test_unknown_log_is_empty(self):
        self.assertEqual(self.answer('no-such-log'), {'alerts': [], 'pending': False})

    def test_training_helper_sees_own_logs_and_own_rules_only(self):
        trainee = make_user('trainee')
        set_forced_private(UserProfile.objects.create(user=trainee), True)
        trainee.refresh_from_db()
        key = resolve_viewer_rule_set_key(trainee)
        self.assertNotEqual(key, 'shared')
        self.add('open-log', 'FRST', recipient_user=trainee)
        own = self.add('add-log', 'Addition', 'team alert', recipient_user=trainee)
        self.cache_warnings(own, [warning('own alert')], key)
        self.add('spor-log', 'Spor', 'hidden log')
        self.add('hidden-log', 'FRST', 'hidden')
        self.client.force_login(trainee)
        self.assertEqual(self.messages(), ['own alert'])
        self.assertEqual(self.messages('hidden-log'), [])


class PageTests(RelatedAlertsTestBase):
    def test_analyzer_page_has_the_endpoint_and_script(self):
        page = self.client.get(reverse('log_analyzer'))
        self.assertContains(page, f'relatedAlertsUrl: "{reverse("related_alerts_api")}"')
        self.assertContains(page, 'js/log_analyzer/related_alerts')
