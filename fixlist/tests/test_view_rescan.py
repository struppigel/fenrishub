"""Opening a log page rescans the log in the background (at once under the test runner)."""
from unittest import mock

from django.core.cache import cache
from django.urls import reverse
from django.utils import timezone

from ..analyzer import ANALYSIS_PAYLOAD_FORMAT, analyze_log_text, invalidate_rule_buckets_cache
from ..models import AnalysisTiming, UploadedLog, UploadedLogAnalysis
from ..upload_utils import _rescan_lock_key, schedule_view_rescan
from .factories import make_rule, make_uploaded_log
from .test_off_rule_statuses import OffStatusesBase


class ViewRescanTests(OffStatusesBase):
    def setUp(self):
        super().setUp()
        self.client.force_login(self.mentor)
        self.url = reverse('view_uploaded_log', args=['the-log'])

    def view(self):
        response = self.client.get(self.url)
        self.assertEqual(response.status_code, 200)
        return response

    def test_new_rule_counts_after_a_view(self):
        self.log.refresh_from_db()
        before = self.log.count_malware
        make_rule('nothing known', status='B', owner=self.mentor)
        self.view()
        self.log.refresh_from_db()
        self.assertEqual(self.log.count_malware, before + 1)
        stats = {stat.label: stat.value for stat in self.view().context['highlight'].stats}
        self.assertEqual(stats['B'], str(before + 1))

    def test_same_result_writes_nothing(self):
        def state():
            return (
                list(UploadedLogAnalysis.objects.values_list('pk', 'rule_set_key', 'updated_at')),
                UploadedLog.objects.get(pk=self.log.pk).updated_at,
                AnalysisTiming.objects.count(),
            )
        before = state()
        self.view()
        self.assertEqual(state(), before)

    def test_analyses_without_turned_off_statuses_are_kept_current(self):
        self.turn_off('B')
        self.view()
        filtered = UploadedLogAnalysis.objects.filter(rule_set_key='shared|off=B')
        self.assertTrue(filtered.exists())
        make_rule('nothing known', status='C', owner=self.mentor)
        # Another helper's view must not leave the trainee's page without verdicts.
        self.client.force_login(self.mentor)
        self.view()
        statuses = self.statuses(filtered.get().payload)
        self.assertEqual(statuses['nothing known'], 'C')

    def test_trashed_and_unanalyzed_logs_are_not_rescanned(self):
        fixlog = make_uploaded_log('fix-log', content='x\n', log_type='Fixlog')
        self.assertFalse(schedule_view_rescan(fixlog, 'shared'))
        self.log.deleted_at = timezone.now()
        self.assertFalse(schedule_view_rescan(self.log, 'shared'))

    def test_one_rescan_at_a_time(self):
        cache.add(_rescan_lock_key(self.log.pk, 'shared'), 1)
        self.assertFalse(schedule_view_rescan(self.log, 'shared'))

    def test_failed_rescan_keeps_the_page_and_frees_the_lock(self):
        with mock.patch('fixlist.upload_utils._rescan_viewed_log', side_effect=RuntimeError), \
                self.assertLogs('fixlist.upload_utils', 'ERROR'):
            self.view()
        self.assertTrue(schedule_view_rescan(self.log, 'shared'))

    def assert_rescans(self, expected):
        with mock.patch('fixlist.upload_utils._rescan_viewed_log') as rescan:
            self.view()
        self.assertEqual(rescan.called, expected)

    def test_second_view_without_changes_does_not_rescan(self):
        self.view()
        self.assert_rescans(False)

    def test_changed_rules_rescan(self):
        self.view()
        rule = make_rule('nothing known', status='B', owner=self.mentor)
        self.assert_rescans(True)
        self.view()
        rule.status = 'C'
        rule.save()
        self.assert_rescans(True)

    def test_rules_version_bump_rescans(self):
        self.view()
        invalidate_rule_buckets_cache()
        self.assert_rescans(True)

    def test_changed_content_or_log_type_rescans(self):
        self.assertTrue(schedule_view_rescan(self.log, 'shared'))
        for field, value in (('content_hash', 'x' * 32), ('log_type', 'Addition')):
            with self.subTest(field):
                self.assertFalse(schedule_view_rescan(self.log, 'shared'))
                changed = UploadedLog.objects.get(pk=self.log.pk)
                setattr(changed, field, value)
                self.assertTrue(schedule_view_rescan(changed, 'shared'))

    def test_dropped_analysis_rescans(self):
        self.view()
        UploadedLogAnalysis.objects.filter(upload=self.log).delete()
        self.assertTrue(schedule_view_rescan(self.log, 'shared'))

    def test_rule_saved_during_a_rescan_rescans_again(self):
        def save_rule(*_args):
            make_rule('nothing known', status='B', owner=self.mentor)
        with mock.patch('fixlist.upload_utils._rescan_viewed_log', side_effect=save_rule):
            self.view()
        self.assert_rescans(True)

    def test_outdated_analysis_is_made_once_per_view(self):
        """After a format bump every saved analysis is outdated: one run each, and the stats follow."""
        UploadedLog.objects.filter(pk=self.log.pk).update(count_malware=99)
        analysis = UploadedLogAnalysis.objects.get(upload=self.log, rule_set_key='shared')
        analysis.payload['format'] = ANALYSIS_PAYLOAD_FORMAT - 1
        analysis.save()
        with mock.patch('fixlist.analyzer.analyze_log_text', wraps=analyze_log_text) as recalculated, \
                mock.patch('fixlist.upload_utils.analyze_log_text', wraps=analyze_log_text) as others:
            self.view()
        self.assertEqual(recalculated.call_count + others.call_count, 1)
        self.log.refresh_from_db()
        self.assertEqual(self.log.count_malware, 1)

    def test_unanalyzed_log_type_starts_nothing(self):
        make_uploaded_log('fix-log', content='x\n', log_type='Fixlog')
        with mock.patch('fixlist.views.uploads.schedule_cached_analysis_refresh') as refresh:
            self.client.get(reverse('view_uploaded_log', args=['fix-log']))
        refresh.assert_not_called()

    def test_trashed_log_without_an_analysis_gets_one(self):
        UploadedLogAnalysis.objects.filter(upload=self.log).delete()
        UploadedLog.objects.filter(pk=self.log.pk).update(deleted_at=timezone.now())
        self.view()
        self.assertTrue(UploadedLogAnalysis.objects.filter(upload=self.log, rule_set_key='shared').exists())
