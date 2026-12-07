"""When a cached analysis is still usable, tested in Python
(upload_utils.get_fresh_cached_analysis) and in SQL
(tagging.fresh_analyses_any_key): both must agree, the log type included, so
searches and counts read exactly the analyses a log page would serve."""

import importlib

from django.apps import apps
from django.test import SimpleTestCase, TestCase

from ..fact_service import logs_with_facts
from ..log_types import analysis_log_type_fresh
from ..models import Fact, RuleTag, UploadedLog, UploadedLogAnalysis
from ..rule_usage import rule_log_counts
from ..tagging import fresh_analyses_any_key, logs_with_tags, tag_summary_of
from ..upload_utils import get_fresh_cached_analysis, store_cached_analysis
from .factories import make_rule, make_uploaded_log, make_user
from .test_uploaded_log_rule_hits import rule_payload

backfill = importlib.import_module('fixlist.migrations.0135_tag_summary_log_type')

PAYLOAD_TYPES = (None, 'FRST', 'Addition', 'Spor')
UPLOAD_TYPES = ('FRST', 'Addition', 'FRST&Addition', 'Spor', 'Unknown', 'ESET', '')


class LogTypeRuleTests(SimpleTestCase):
    def test_analysis_log_type_fresh(self):
        self.assertTrue(analysis_log_type_fresh('Spor', 'Spor'))
        self.assertFalse(analysis_log_type_fresh('FRST', 'Addition'))
        self.assertFalse(analysis_log_type_fresh('FRST', 'Unknown'))
        # Before log type scopes: right for the FRST types and undetected logs only.
        for log_type in ('FRST', 'Addition', 'FRST&Addition', 'Unknown', ''):
            self.assertTrue(analysis_log_type_fresh(None, log_type), log_type)
        for log_type in ('Spor', 'ESET', 'Unknown '):
            self.assertFalse(analysis_log_type_fresh(None, log_type), log_type)


class FreshnessParityTests(TestCase):
    def setUp(self):
        self.counter = 0

    def stored(self, payload_type, upload_type, summary):
        """`summary`: 'full', 'none' (not stored) or 'old' (stored without the log type)."""
        self.counter += 1
        log = make_uploaded_log(f'log-{self.counter}', content=f'x {self.counter}', log_type=upload_type)
        payload = rule_payload()
        if payload_type is not None:
            payload['log_type'] = payload_type
        store_cached_analysis(log, 'shared', payload)
        if summary == 'none':
            UploadedLogAnalysis.objects.filter(upload=log).update(tag_summary=None)
        elif summary == 'old':
            old = {key: value for key, value in tag_summary_of(payload).items() if key != 'log_type'}
            UploadedLogAnalysis.objects.filter(upload=log).update(tag_summary=old)
        return log

    def test_sql_agrees_with_python(self):
        for summary in ('full', 'none', 'old'):
            for payload_type in PAYLOAD_TYPES:
                for upload_type in UPLOAD_TYPES:
                    with self.subTest(payload=payload_type, upload=upload_type, summary=summary):
                        log = self.stored(payload_type, upload_type, summary)
                        python = get_fresh_cached_analysis(log, 'shared') is not None
                        sql = fresh_analyses_any_key(UploadedLog.objects.filter(pk=log.pk)).exists()
                        self.assertEqual(sql, python)
                        self.assertEqual(python, analysis_log_type_fresh(payload_type, upload_type))

    def test_summary_carries_the_log_type(self):
        self.assertEqual(tag_summary_of({**rule_payload(), 'log_type': 'Spor'})['log_type'], 'Spor')
        self.assertIsNone(tag_summary_of(rule_payload())['log_type'])


class TypeChangeTests(TestCase):
    """A log whose type changed since its analysis is not read until analyzed again."""

    def setUp(self):
        owner = make_user('owner')
        self.rule = make_rule('a', owner=owner)
        self.tag = RuleTag.objects.create(name='stealer')
        self.rule.tags.add(self.tag)
        self.fact = Fact.objects.create(name='nvidia installed')
        self.log = make_uploaded_log('amber-falcon', content='a', log_type='FRST')
        payload = {**rule_payload([[self.rule.pk]]), 'log_type': 'FRST'}
        payload['facts'] = [{'id': self.fact.pk, 'line_indexes': [0], 'line_nos': [1], 'wholelog': False}]
        store_cached_analysis(self.log, 'shared', payload)

    def found(self):
        live = UploadedLog.objects.live()
        return (
            rule_log_counts([self.rule])[self.rule.pk],
            logs_with_tags([self.tag.pk], 'shared', live),
            logs_with_facts([self.fact.pk], 'shared', live),
        )

    def test_found_while_the_type_holds_and_unanalyzed_after(self):
        self.assertEqual(self.found(), (1, ([self.log.pk], 0), ([self.log.pk], 0)))
        UploadedLog.objects.filter(pk=self.log.pk).update(log_type='Addition')
        self.assertEqual(self.found(), (0, ([], 1), ([], 1)))


class SummaryLogTypeBackfillTests(TestCase):
    def setUp(self):
        self.log = make_uploaded_log('amber-falcon', content='a', log_type='Spor')
        store_cached_analysis(self.log, 'shared', {**rule_payload(), 'log_type': 'Spor'})
        self.analysis = UploadedLogAnalysis.objects.get(upload=self.log)

    def _drop_key(self):
        summary = dict(self.analysis.tag_summary)
        del summary['log_type']
        UploadedLogAnalysis.objects.filter(pk=self.analysis.pk).update(tag_summary=summary)

    def test_adds_the_key_and_can_run_again(self):
        self._drop_key()
        # Without the key the payload is read instead: still fresh, only slower.
        self.assertTrue(fresh_analyses_any_key(UploadedLog.objects.all()).exists())
        backfill.add_log_types(apps, None)
        backfill.add_log_types(apps, None)
        self.analysis.refresh_from_db()
        self.assertEqual(self.analysis.tag_summary, tag_summary_of(self.analysis.payload))
        self.assertTrue(fresh_analyses_any_key(UploadedLog.objects.all()).exists())

    def test_leaves_missing_summaries_alone(self):
        UploadedLogAnalysis.objects.filter(pk=self.analysis.pk).update(tag_summary=None)
        backfill.add_log_types(apps, None)
        self.analysis.refresh_from_db()
        self.assertIsNone(self.analysis.tag_summary)
