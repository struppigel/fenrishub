"""The rules an analysis credited, stored as rows (UploadedLogRuleHit) with
the cached analysis: written by UploadedLogAnalysis.save() from the rule ids
of its `tag_summary`, so they always equal it, go with it, and are filled for
analyses stored before the table existed (migration 0134)."""

import importlib
import io
from unittest import mock

from django.apps import apps
from django.contrib.auth.models import User
from django.core.management import call_command
from django.test import TestCase
from django.urls import reverse

from ..analyzer import ANALYSIS_PAYLOAD_FORMAT
from ..models import Fact, UploadedLogAnalysis, UploadedLogFact, UploadedLogRuleHit
from ..tagging import payload_rule_ids, tag_summary_of
from ..upload_utils import store_cached_analysis
from .factories import make_rule, make_uploaded_log, make_user

backfill = importlib.import_module('fixlist.migrations.0134_uploaded_log_rule_hit_rows')


def rule_payload(line_rule_ids=(), warning_rule_ids=(), wholelog_rule_ids=()):
    """An analysis payload whose lines, warnings and whole-log rules credit the given rule ids."""
    return {
        'format': ANALYSIS_PAYLOAD_FORMAT,
        'lines': [{'line': f'line {index}', 'rule_ids': list(ids)} for index, ids in enumerate(line_rule_ids)],
        'warnings': [{'code': 'alert', 'rule_ids': list(ids)} for ids in warning_rule_ids],
        'wholelog_rule_ids': list(wholelog_rule_ids),
        'summary': {},
    }


def _hits(analysis):
    return sorted(UploadedLogRuleHit.objects.filter(analysis=analysis).values_list('rule_id', flat=True))


class StoredRuleHitTests(TestCase):
    def setUp(self):
        self.owner = make_user('owner')
        self.line_rule = make_rule('a', owner=self.owner)
        self.alert_rule = make_rule('b', owner=self.owner)
        self.whole_rule = make_rule('c', owner=self.owner)
        self.log = make_uploaded_log('amber-falcon', content='a\nb', log_type='FRST')

    def _analysis(self, key='shared'):
        return UploadedLogAnalysis.objects.get(upload=self.log, rule_set_key=key)

    def test_rows_from_lines_warnings_and_whole_log(self):
        store_cached_analysis(self.log, 'shared', rule_payload(
            [[self.line_rule.pk], [], [self.line_rule.pk]], [[self.alert_rule.pk]], [self.whole_rule.pk],
        ))
        self.assertEqual(_hits(self._analysis()), sorted([self.line_rule.pk, self.alert_rule.pk, self.whole_rule.pk]))

    def test_storing_again_writes_only_the_difference(self):
        store_cached_analysis(self.log, 'shared', rule_payload([[self.line_rule.pk, self.alert_rule.pk]]))
        kept = UploadedLogRuleHit.objects.get(rule=self.line_rule)
        store_cached_analysis(self.log, 'shared', rule_payload([[self.line_rule.pk]], [], [self.whole_rule.pk]))
        self.assertEqual(_hits(self._analysis()), sorted([self.line_rule.pk, self.whole_rule.pk]))
        self.assertTrue(UploadedLogRuleHit.objects.filter(pk=kept.pk).exists())

    def test_a_payload_crediting_nothing_clears_them(self):
        store_cached_analysis(self.log, 'shared', rule_payload([[self.line_rule.pk]]))
        store_cached_analysis(self.log, 'shared', rule_payload())
        self.assertFalse(UploadedLogRuleHit.objects.exists())

    def test_writes_that_leave_the_payload_alone_keep_the_rows(self):
        store_cached_analysis(self.log, 'shared', rule_payload([[self.line_rule.pk]]))
        analysis = self._analysis()
        UploadedLogAnalysis.objects.filter(pk=analysis.pk).update(tag_summary={'format': 1, 'rule_ids': []})
        analysis.refresh_from_db()
        analysis.line_tags = None
        analysis.save(update_fields=['line_tags'])
        self.assertEqual(_hits(analysis), [self.line_rule.pk])

    def test_a_deleted_rule_in_the_payload_is_left_out(self):
        gone = make_rule('gone', owner=self.owner)
        gone_pk = gone.pk
        gone.delete()
        store_cached_analysis(self.log, 'shared', rule_payload([[gone_pk], [self.line_rule.pk]]))
        self.assertEqual(_hits(self._analysis()), [self.line_rule.pk])

    def test_each_rule_set_has_its_own_rows(self):
        store_cached_analysis(self.log, 'shared', rule_payload([[self.line_rule.pk]]))
        store_cached_analysis(self.log, 'private:7', rule_payload([[self.alert_rule.pk]]))
        self.assertEqual(_hits(self._analysis('shared')), [self.line_rule.pk])
        self.assertEqual(_hits(self._analysis('private:7')), [self.alert_rule.pk])

    def test_rows_go_with_their_analysis(self):
        store_cached_analysis(self.log, 'shared', rule_payload([[self.line_rule.pk]]))
        UploadedLogAnalysis.objects.filter(upload=self.log).delete()
        self.assertFalse(UploadedLogRuleHit.objects.exists())

    def test_rows_go_with_their_upload(self):
        store_cached_analysis(self.log, 'shared', rule_payload([[self.line_rule.pk]]))
        self.log.delete()
        self.assertFalse(UploadedLogRuleHit.objects.exists())

    def test_rows_go_with_their_rule(self):
        store_cached_analysis(self.log, 'shared', rule_payload([[self.line_rule.pk, self.alert_rule.pk]]))
        self.line_rule.delete()
        self.assertEqual(_hits(self._analysis()), [self.alert_rule.pk])


class RuleHitBackfillTests(TestCase):
    def setUp(self):
        owner = make_user('owner')
        self.rule = make_rule('a', owner=owner)
        self.other = make_rule('b', owner=owner)
        self.log = make_uploaded_log('amber-falcon', content='a\nb', log_type='FRST')
        store_cached_analysis(self.log, 'shared', rule_payload([[self.rule.pk]], [], [self.other.pk]))
        self.analysis = UploadedLogAnalysis.objects.get(upload=self.log)

    def test_rebuilds_the_rows_and_can_run_again(self):
        UploadedLogRuleHit.objects.all().delete()
        backfill.build_rule_hits(apps, None)
        self.assertEqual(_hits(self.analysis), sorted([self.rule.pk, self.other.pk]))
        backfill.build_rule_hits(apps, None)
        self.assertEqual(UploadedLogRuleHit.objects.count(), 2)

    def test_reads_the_payload_where_no_summary_was_stored(self):
        UploadedLogAnalysis.objects.filter(pk=self.analysis.pk).update(tag_summary=None)
        UploadedLogRuleHit.objects.all().delete()
        backfill.build_rule_hits(apps, None)
        self.assertEqual(_hits(self.analysis), sorted(payload_rule_ids(self.analysis.payload)))

    def test_skips_rules_deleted_since(self):
        UploadedLogRuleHit.objects.all().delete()
        UploadedLogAnalysis.objects.filter(pk=self.analysis.pk).update(
            tag_summary={'format': ANALYSIS_PAYLOAD_FORMAT, 'rule_ids': [self.rule.pk, 999999]},
        )
        backfill.build_rule_hits(apps, None)
        self.assertEqual(_hits(self.analysis), [self.rule.pk])


class RebuildCommandTests(TestCase):
    """rebuild_analysis_rows: rewrites both kinds of rows, stale ones included."""

    def setUp(self):
        # The command lowers its own priority (os.nice): not the test runner's.
        patcher = mock.patch('fixlist.management.commands.rebuild_analysis_rows.lower_process_priority')
        self.lower_priority = patcher.start()
        self.addCleanup(patcher.stop)

    def test_rewrites_missing_and_stale_rows(self):
        owner = make_user('owner')
        rule, stale_rule = make_rule('a', owner=owner), make_rule('b', owner=owner)
        fact = Fact.objects.create(name='nvidia installed')
        log = make_uploaded_log('amber-falcon', content='a', log_type='FRST')
        payload = rule_payload([[rule.pk]])
        payload['facts'] = [{'id': fact.pk, 'line_indexes': [0], 'line_nos': [1], 'wholelog': False}]
        store_cached_analysis(log, 'shared', payload)
        analysis = UploadedLogAnalysis.objects.get(upload=log)
        UploadedLogRuleHit.objects.all().delete()
        UploadedLogFact.objects.all().delete()
        UploadedLogRuleHit.objects.create(analysis=analysis, rule=stale_rule)
        UploadedLogAnalysis.objects.filter(pk=analysis.pk).update(tag_summary=None)
        call_command('rebuild_analysis_rows', stdout=io.StringIO())
        self.assertEqual(_hits(analysis), [rule.pk])
        self.assertEqual(list(UploadedLogFact.objects.values_list('fact_id', 'line_no')), [(fact.pk, 1)])
        analysis.refresh_from_db()
        self.assertEqual(analysis.tag_summary, tag_summary_of(payload))

    def test_skips_an_analysis_saved_while_it_runs(self):
        owner = make_user('owner')
        old_rule, new_rule = make_rule('a', owner=owner), make_rule('b', owner=owner)
        log = make_uploaded_log('amber-falcon', content='a', log_type='FRST')
        store_cached_analysis(log, 'shared', rule_payload([[old_rule.pk]]))
        command = importlib.import_module('fixlist.management.commands.rebuild_analysis_rows')
        derive = command.tag_summary_of

        def rescanned_meanwhile(payload):
            # A rescan saves the analysis after the command read it.
            store_cached_analysis(log, 'shared', rule_payload([[new_rule.pk]]))
            return derive(payload)

        with mock.patch.object(command, 'tag_summary_of', rescanned_meanwhile):
            call_command('rebuild_analysis_rows', stdout=io.StringIO())
        analysis = UploadedLogAnalysis.objects.get(upload=log)
        self.assertEqual(_hits(analysis), [new_rule.pk])
        self.assertEqual(analysis.tag_summary['rule_ids'], [new_rule.pk])

    def test_rewrites_a_summary_without_the_log_type(self):
        log = make_uploaded_log('amber-falcon', content='a', log_type='Spor')
        store_cached_analysis(log, 'shared', {**rule_payload(), 'log_type': 'Spor'})
        analysis = UploadedLogAnalysis.objects.get(upload=log)
        summary = dict(analysis.tag_summary)
        del summary['log_type']
        UploadedLogAnalysis.objects.filter(pk=analysis.pk).update(tag_summary=summary)
        call_command('rebuild_analysis_rows', stdout=io.StringIO())
        analysis.refresh_from_db()
        self.assertEqual(analysis.tag_summary['log_type'], 'Spor')


class RebuildAdminTests(TestCase):
    """Uploaded logs > Rebuild analysis rows: starts the command in the background."""

    def setUp(self):
        self.client.force_login(User.objects.create_superuser(username='root', password='pw'))
        self.url = reverse('admin:fixlist_uploadedlog_rebuild_rows')

    def test_linked_from_the_uploaded_logs_list(self):
        response = self.client.get(reverse('admin:fixlist_uploadedlog_changelist'))
        self.assertContains(response, self.url)

    def test_page_explains_and_starts_nothing(self):
        with mock.patch('fixlist.admin.start_rebuild_rows_process') as start:
            response = self.client.get(self.url)
        start.assert_not_called()
        self.assertContains(response, 'Start rebuild')

    def test_post_starts_the_background_process(self):
        with mock.patch('fixlist.admin.start_rebuild_rows_process', return_value=4242) as start:
            response = self.client.post(self.url, follow=True)
        start.assert_called_once_with()
        self.assertContains(response, 'pid 4242')

    def test_non_staff_user_starts_nothing(self):
        self.client.force_login(make_user('alice'))
        with mock.patch('fixlist.admin.start_rebuild_rows_process') as start:
            self.client.post(self.url)
        start.assert_not_called()
