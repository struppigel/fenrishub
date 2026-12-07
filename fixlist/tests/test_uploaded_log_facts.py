"""The facts an analysis found, stored as rows (UploadedLogFact) with the
cached analysis: written by UploadedLogAnalysis.save() from the payload's
`facts`, so they always equal it, go with it, and are filled for analyses
stored before the table existed (migration 0132)."""

import importlib

from django.apps import apps
from django.contrib.auth.models import User
from django.test import SimpleTestCase, TestCase

from ..analyzer import ANALYSIS_PAYLOAD_FORMAT, invalidate_rule_buckets_cache
from ..fact_index import fact_rows
from ..models import Fact, FactRule, UploadedLog, UploadedLogAnalysis, UploadedLogFact, UserProfile
from ..upload_utils import store_cached_analysis
from .factories import make_uploaded_log

backfill = importlib.import_module('fixlist.migrations.0132_uploaded_log_fact_rows')


def _payload(facts=None):
    payload = {'format': ANALYSIS_PAYLOAD_FORMAT, 'lines': [], 'summary': {}, 'warnings': []}
    if facts is not None:
        payload['facts'] = facts
    return payload


def _item(fact_id, line_indexes=(), line_nos=None, wholelog=False):
    return {
        'id': fact_id,
        'line_indexes': list(line_indexes),
        'line_nos': list(line_nos if line_nos is not None else [index + 1 for index in line_indexes]),
        'wholelog': wholelog,
    }


def _rows(analysis):
    return sorted(
        UploadedLogFact.objects.filter(analysis=analysis).values_list('fact_id', 'line_index', 'line_no'),
        key=lambda row: (row[0], -1 if row[1] is None else row[1]),
    )


class FactRowsTests(SimpleTestCase):
    def test_lines_and_whole_log(self):
        self.assertEqual(
            fact_rows([_item(3, [0, 4], [2, 9], wholelog=True), _item(5, wholelog=True)]),
            [(3, 0, 2), (3, 4, 9), (3, None, None), (5, None, None)],
        )

    def test_missing_or_short_line_numbers(self):
        self.assertEqual(
            fact_rows([{'id': 1, 'line_indexes': [0, 1], 'line_nos': [7]}, {'id': 2, 'line_indexes': [3]}]),
            [(1, 0, 7), (1, 1, None), (2, 3, None)],
        )

    def test_malformed_items_and_repeats_are_dropped(self):
        self.assertEqual(
            fact_rows([
                'junk', {'id': 'x', 'line_indexes': [1]}, {'id': True, 'wholelog': True},
                {'id': 4, 'line_indexes': [1, 'two', None, -1, 1], 'line_nos': [2, 3, 4, 5, 2]},
                {'id': 4, 'wholelog': True}, {'id': 4, 'wholelog': True},
            ]),
            [(4, 1, 2), (4, None, None)],
        )

    def test_nothing(self):
        self.assertEqual(fact_rows(None), [])
        self.assertEqual(fact_rows([]), [])


class StoredFactRowsTests(TestCase):
    def setUp(self):
        self.fact = Fact.objects.create(name='Kaspersky installed')
        self.other = Fact.objects.create(name='NVIDIA installed')
        self.log = make_uploaded_log('amber-falcon', content='a\nb\nc', log_type='FRST')

    def test_rows_equal_the_payload_facts(self):
        store_cached_analysis(self.log, 'shared', _payload([
            _item(self.fact.pk, [0, 2], [1, 3]), _item(self.other.pk, wholelog=True),
        ]))
        analysis = UploadedLogAnalysis.objects.get(upload=self.log, rule_set_key='shared')
        self.assertEqual(_rows(analysis), [
            (self.fact.pk, 0, 1), (self.fact.pk, 2, 3), (self.other.pk, None, None),
        ])

    def test_storing_again_replaces_the_rows(self):
        store_cached_analysis(self.log, 'shared', _payload([_item(self.fact.pk, [0])]))
        store_cached_analysis(self.log, 'shared', _payload([_item(self.other.pk, [1])]))
        analysis = UploadedLogAnalysis.objects.get(upload=self.log)
        self.assertEqual(_rows(analysis), [(self.other.pk, 1, 2)])

    def test_a_payload_without_facts_clears_them(self):
        store_cached_analysis(self.log, 'shared', _payload([_item(self.fact.pk, [0])]))
        store_cached_analysis(self.log, 'shared', _payload())
        self.assertFalse(UploadedLogFact.objects.exists())

    def test_created_directly_gets_rows_too(self):
        analysis = UploadedLogAnalysis.objects.create(
            upload=self.log, payload=_payload([_item(self.fact.pk, [1])]),
            source_content_hash=self.log.content_hash,
        )
        self.assertEqual(_rows(analysis), [(self.fact.pk, 1, 2)])

    def test_writes_that_leave_the_payload_alone_keep_the_rows(self):
        store_cached_analysis(self.log, 'shared', _payload([_item(self.fact.pk, [0])]))
        analysis = UploadedLogAnalysis.objects.get(upload=self.log)
        UploadedLogAnalysis.objects.filter(pk=analysis.pk).update(line_tags={'sigs': {}, 'lines': {}})
        analysis.refresh_from_db()
        analysis.line_tags = None
        analysis.save(update_fields=['line_tags'])
        self.assertEqual(_rows(analysis), [(self.fact.pk, 0, 1)])

    def test_a_deleted_fact_in_the_payload_is_left_out(self):
        gone = Fact.objects.create(name='gone')
        gone_pk = gone.pk
        gone.delete()
        store_cached_analysis(self.log, 'shared', _payload([_item(gone_pk, [0]), _item(self.fact.pk, [1])]))
        self.assertEqual(_rows(UploadedLogAnalysis.objects.get(upload=self.log)), [(self.fact.pk, 1, 2)])

    def test_each_rule_set_has_its_own_rows(self):
        store_cached_analysis(self.log, 'shared', _payload([_item(self.fact.pk, [0])]))
        store_cached_analysis(self.log, 'private:7', _payload([_item(self.other.pk, [2])]))
        self.assertEqual(
            _rows(UploadedLogAnalysis.objects.get(upload=self.log, rule_set_key='private:7')),
            [(self.other.pk, 2, 3)],
        )
        self.assertEqual(
            _rows(UploadedLogAnalysis.objects.get(upload=self.log, rule_set_key='shared')),
            [(self.fact.pk, 0, 1)],
        )


class FactRowLifetimeTests(TestCase):
    def setUp(self):
        self.fact = Fact.objects.create(name='Kaspersky installed')
        self.log = make_uploaded_log('amber-falcon', content='a\nb', log_type='FRST')

    def _store(self, key='shared', log=None):
        store_cached_analysis(log or self.log, key, _payload([_item(self.fact.pk, [0], wholelog=True)]))

    def test_rows_go_with_their_analysis(self):
        self._store()
        UploadedLogAnalysis.objects.filter(upload=self.log).delete()
        self.assertFalse(UploadedLogFact.objects.exists())

    def test_rows_go_with_their_upload(self):
        self._store()
        self.log.delete()
        self.assertFalse(UploadedLogFact.objects.exists())

    def test_rows_go_with_their_fact(self):
        self._store()
        self.fact.delete()
        self.assertFalse(UploadedLogFact.objects.exists())

    def test_rows_go_when_the_log_is_no_longer_analyzed(self):
        self._store()
        UploadedLog.objects.filter(pk=self.log.pk).update(log_type='Unknown', content='just text')
        self.log.refresh_from_db()
        self.log.recalculate_analysis_stats()
        self.assertFalse(UploadedLogAnalysis.objects.filter(upload=self.log).exists())
        self.assertFalse(UploadedLogFact.objects.exists())

    def test_private_rows_go_with_their_user(self):
        user = User.objects.create_user(username='bob', password='pw')
        self._store()
        self._store(key=f'private:{user.pk}')
        user.delete()
        self.assertEqual(
            list(UploadedLogFact.objects.order_by().values_list('analysis__rule_set_key', flat=True).distinct()),
            ['shared'],
        )


class AnalysisWritesFactRowsTests(TestCase):
    """End to end: the analyzer finds a fact, and the stats recalculation
    stores it for the shared and the recipient's rule set."""

    LOG = 'Scan result of Farbar Recovery Scan Tool\nKaspersky Endpoint Security\n\nC:\\evil.exe'

    def setUp(self):
        invalidate_rule_buckets_cache()
        self.owner = User.objects.create_user(username='owner', password='pw')
        self.helper = User.objects.create_user(username='helper', password='pw')
        UserProfile.objects.create(user=self.helper, rule_set_mode='private')
        self.fact = Fact.objects.create(name='Kaspersky installed')
        FactRule.objects.create(owner=self.owner, fact=self.fact, match_type='substring', source_text='Kaspersky')
        FactRule.objects.create(owner=self.helper, fact=self.fact, match_type='substring', source_text='evil.exe')
        invalidate_rule_buckets_cache()

    def test_shared_and_private_rows(self):
        log = make_uploaded_log('amber-falcon', content=self.LOG, log_type='FRST', recipient_user=self.helper)
        log.recalculate_analysis_stats()
        shared = UploadedLogAnalysis.objects.get(upload=log, rule_set_key='shared')
        private = UploadedLogAnalysis.objects.get(upload=log, rule_set_key=f'private:{self.helper.pk}')
        # The shared set holds the owner's rule, the private set the helper's.
        self.assertEqual(_rows(shared), [(self.fact.pk, 1, 2)])
        self.assertEqual(_rows(private), [(self.fact.pk, 2, 4)])
        for analysis in (shared, private):
            self.assertEqual(_rows(analysis), sorted(fact_rows(analysis.payload['facts'])))


class BackfillTests(TestCase):
    def setUp(self):
        self.fact = Fact.objects.create(name='Kaspersky installed')
        self.log = make_uploaded_log('amber-falcon', content='a\nb', log_type='FRST')
        store_cached_analysis(self.log, 'shared', _payload([_item(self.fact.pk, [1], wholelog=True)]))
        other = make_uploaded_log('bold-heron', content='c', log_type='FRST')
        store_cached_analysis(other, 'shared', _payload())
        self.analysis = UploadedLogAnalysis.objects.get(upload=self.log)

    def test_rebuilds_the_rows_and_can_run_again(self):
        UploadedLogFact.objects.all().delete()
        backfill.build_fact_rows(apps, None)
        self.assertEqual(_rows(self.analysis), [(self.fact.pk, None, None), (self.fact.pk, 1, 2)])
        backfill.build_fact_rows(apps, None)
        self.assertEqual(UploadedLogFact.objects.count(), 2)

    def test_skips_facts_deleted_since(self):
        gone = Fact.objects.create(name='gone')
        UploadedLogAnalysis.objects.filter(pk=self.analysis.pk).update(payload=_payload([
            _item(gone.pk, [0]), _item(self.fact.pk, [1]),
        ]))
        UploadedLogFact.objects.all().delete()
        Fact.objects.filter(pk=gone.pk).delete()
        backfill.build_fact_rows(apps, None)
        self.assertEqual(_rows(self.analysis), [(self.fact.pk, 1, 2)])
