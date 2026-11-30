import importlib

from django.apps import apps
from django.contrib.auth.models import User
from django.test import TestCase
from django.utils import timezone

from ..models import Fixlist, InfectionCase, InfectionCaseFixlist

migration = importlib.import_module('fixlist.migrations.0124_hide_fixlists_of_closed_cases')


class HideFixlistsOfClosedCasesMigrationTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username='alice', password='password123')

    def _case(self, username, **kwargs):
        return InfectionCase.objects.create(
            owner=self.user, username=username, auto_assign_new_items=False, **kwargs,
        )

    def _fixlist(self, *cases):
        fixlist = Fixlist.objects.create(owner=self.user, username='nobody', content='fix')
        for case in cases:
            InfectionCaseFixlist.objects.create(case=case, fixlist=fixlist)
        return fixlist

    def _run(self):
        migration.hide_fixlists_of_closed_cases(apps, None)

    def _is_public(self, fixlist):
        fixlist.refresh_from_db()
        return fixlist.is_public

    def test_hides_fixlists_of_closed_real_cases(self):
        closed = self._fixlist(self._case('u1', status=InfectionCase.STATUS_CLOSED))
        open_ = self._fixlist(self._case('u2'))
        unlinked = self._fixlist()

        self._run()

        self.assertFalse(self._is_public(closed))
        self.assertTrue(self._is_public(open_))
        self.assertTrue(self._is_public(unlinked))

    def test_keeps_fixlists_of_closed_training_and_trashed_cases(self):
        training = self._fixlist(self._case('u1', status=InfectionCase.STATUS_CLOSED, is_training=True))
        trashed = self._fixlist(self._case('u2', status=InfectionCase.STATUS_CLOSED, deleted_at=timezone.now()))

        self._run()

        self.assertTrue(self._is_public(training))
        self.assertTrue(self._is_public(trashed))

    def test_fixlist_also_in_open_real_case_stays_public(self):
        shared = self._fixlist(
            self._case('u1', status=InfectionCase.STATUS_CLOSED),
            self._case('u2'),
        )

        self._run()

        self.assertTrue(self._is_public(shared))
