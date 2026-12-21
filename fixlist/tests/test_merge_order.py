"""Profile option: which of FRST and Addition goes first in a merge."""

from types import SimpleNamespace

from django.test import SimpleTestCase, TestCase
from django.urls import reverse

from ..models import InfectionCase, InfectionCaseLog, UploadedLog, UserProfile
from ..upload_utils import order_logs_for_merge
from .uploaded_log_shared_setup import UploadedLogSharedSetupMixin

FRST = 'Scan result of Farbar Recovery Scan Tool\nfrst body'
ADDITION = 'Additional scan result of Farbar Recovery Scan Tool\naddition body'


class OrderLogsForMergeTests(SimpleTestCase):

    def _order(self, names, first):
        logs = [SimpleNamespace(name=name, log_type=name.rstrip('12')) for name in names]
        return [log.name for log in order_logs_for_merge(logs, first)]

    def test_chosen_type_goes_first(self):
        for names in (['FRST', 'Addition'], ['Addition', 'FRST']):
            self.assertEqual(self._order(names, 'Addition'), ['Addition', 'FRST'])
            self.assertEqual(self._order(names, 'FRST'), ['FRST', 'Addition'])

    def test_other_types_keep_their_place(self):
        self.assertEqual(self._order(['FRST', 'ESET', 'Addition'], 'Addition'), ['Addition', 'ESET', 'FRST'])
        self.assertEqual(self._order(['FRST&Addition', 'FRST'], 'Addition'), ['FRST&Addition', 'FRST'])

    def test_logs_of_one_type_keep_the_selection_order(self):
        self.assertEqual(
            self._order(['FRST2', 'Addition2', 'FRST1', 'Addition1'], 'Addition'),
            ['Addition2', 'Addition1', 'FRST2', 'FRST1'],
        )


class MergeOrderViewTests(UploadedLogSharedSetupMixin, TestCase):

    def setUp(self):
        super().setUp()
        self.client.login(username='alice', password='password123')

    def _make(self, upload_id, content, forum_username='forum_user'):
        log = UploadedLog.objects.create(
            upload_id=upload_id, forum_username=forum_username, content=content, recipient_user=self.user,
        )
        log.recalculate_log_type()
        return log

    def _set_first(self, log_type):
        UserProfile.objects.update_or_create(user=self.user, defaults={'merge_first_log_type': log_type})

    def _merge(self, ids, action='merge', url=None, **data):
        self.client.post(
            url or reverse('uploaded_logs'), {'action': action, 'selected_upload_ids': ids, **data},
        )
        # The merged log keeps the id of the first selected one.
        return UploadedLog.objects.get(upload_id=ids[0], deleted_at__isnull=True)

    def test_addition_goes_first_by_default(self):
        UserProfile.objects.filter(user=self.user).delete()
        self._make('frst-log', FRST)
        self._make('addition-log', ADDITION)
        merged = self._merge(['frst-log', 'addition-log'])
        self.assertEqual(merged.content, f'{ADDITION}\n{FRST}')
        self.assertEqual(merged.log_type, 'FRST&Addition')

    def test_frst_goes_first_when_chosen(self):
        self._set_first('FRST')
        self._make('frst-log', FRST)
        self._make('addition-log', ADDITION)
        merged = self._merge(['addition-log', 'frst-log'])
        self.assertEqual(merged.content, f'{FRST}\n{ADDITION}')
        self.assertEqual(merged.log_type, 'FRST&Addition')

    def test_mergealyze_and_confirm_steps_use_the_order(self):
        for action in ('mergealyze', 'confirm_merge', 'confirm_mergealyze'):
            with self.subTest(action):
                self._make(f'frst-{action}', FRST)
                self._make(f'addition-{action}', ADDITION, forum_username=(
                    'other_user' if action.startswith('confirm') else 'forum_user'
                ))
                merged = self._merge(
                    [f'frst-{action}', f'addition-{action}'], action, selected_username='forum_user',
                )
                self.assertEqual(merged.content, f'{ADDITION}\n{FRST}')

    def test_case_merge_uses_the_order(self):
        case = InfectionCase.objects.create(owner=self.user, username='forum_user', auto_assign_new_items=False)
        for upload_id, content in (('case-frst', FRST), ('case-addition', ADDITION)):
            InfectionCaseLog.objects.create(case=case, uploaded_log=self._make(upload_id, content), added_by=self.user)
        merged = self._merge(
            ['case-frst', 'case-addition'], 'merge_logs', reverse('view_infection_case', args=[case.case_id]),
        )
        self.assertEqual(merged.content, f'{ADDITION}\n{FRST}')

    def test_profile_saves_the_option(self):
        url = reverse('profile')
        self.assertContains(self.client.get(url), '<option value="Addition" selected>Addition first</option>', html=True)
        self.client.post(url, {'merge_first_log_type': 'FRST'})
        self.assertEqual(UserProfile.objects.get(user=self.user).merge_first_log_type, 'FRST')
        self.assertContains(self.client.get(url), '<option value="FRST" selected>FRST first</option>', html=True)
        self.client.post(url, {'merge_first_log_type': 'ESET'})
        self.assertEqual(UserProfile.objects.get(user=self.user).merge_first_log_type, 'Addition')
