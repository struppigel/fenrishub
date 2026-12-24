"""Opening a log page rescans the log in the background (at once under the test runner)."""
from unittest import mock

from django.core.cache import cache
from django.urls import reverse
from django.utils import timezone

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
