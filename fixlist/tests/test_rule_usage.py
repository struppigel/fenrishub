"""How many logs each rule decides (rule_usage), and where the rules page and
the rule editor show it: counted from the stored rule hits of fresh analyses
of live logs, in the rule's own rule set."""

from django.db import connection
from django.test import TestCase
from django.test.utils import CaptureQueriesContext
from django.urls import reverse

from ..models import ClassificationRule, Fact, FactRule, UploadedLog, UploadedLogAnalysis, UserProfile
from ..rule_sets import home_rule_set_key
from ..rule_usage import (
    first_decided_line, logs_deciding_rules, rule_log_counts, with_log_count, without_hits,
)
from ..upload_utils import store_cached_analysis
from .factories import make_rule, make_uploaded_log, make_user
from .test_uploaded_log_rule_hits import rule_payload


def _rules(*rules):
    return ClassificationRule.objects.filter(pk__in=[rule.pk for rule in rules]).select_related(
        'owner__fenris_profile',
    )


class UsageBase(TestCase):
    def setUp(self):
        self.shared_owner = make_user('shared-owner')
        UserProfile.objects.create(user=self.shared_owner, rule_set_mode='shared')
        self.private_owner = make_user('private-owner')
        UserProfile.objects.create(user=self.private_owner, rule_set_mode='private')
        self.no_profile_owner = make_user('no-profile')
        self.private_key = f'private:{self.private_owner.pk}'
        self.counter = 0

    def log(self, key, *rule_ids, upload_id=None):
        """A live log whose fresh analysis under `key` credits `rule_ids`."""
        self.counter += 1
        log = make_uploaded_log(upload_id or f'log-{self.counter}', content=f'x {self.counter}', log_type='FRST')
        store_cached_analysis(log, key, rule_payload([list(rule_ids)]))
        return log

    def counts(self, *rules):
        """``{pk: n}`` the three ways, asserting they agree."""
        by_dict = rule_log_counts(list(_rules(*rules)))
        by_annotation = dict(with_log_count(_rules(*rules)).values_list('pk', 'log_count'))
        unused = set(without_hits(_rules(*rules)).values_list('pk', flat=True))
        self.assertEqual(by_dict, by_annotation)
        self.assertEqual(unused, {pk for pk, count in by_dict.items() if count == 0})
        return by_dict


class HomeKeyTests(UsageBase):
    def test_home_keys(self):
        self.assertEqual(home_rule_set_key(self.shared_owner), 'shared')
        self.assertEqual(home_rule_set_key(self.private_owner), self.private_key)
        self.assertEqual(home_rule_set_key(self.no_profile_owner), 'shared')

    def test_a_rule_counts_in_its_own_rule_set_only(self):
        shared_rule = make_rule('a', owner=self.shared_owner)
        private_rule = make_rule('b', owner=self.private_owner)
        orphan_rule = make_rule('c', owner=self.no_profile_owner)
        # Both analyses credit every rule; each rule counts only its home set's.
        self.log('shared', shared_rule.pk, private_rule.pk, orphan_rule.pk)
        self.log('shared', shared_rule.pk)
        self.log(self.private_key, shared_rule.pk, private_rule.pk, orphan_rule.pk)
        self.assertEqual(self.counts(shared_rule, private_rule, orphan_rule), {
            shared_rule.pk: 2, private_rule.pk: 1, orphan_rule.pk: 1,
        })

    def test_counts_take_one_query_for_any_number_of_rule_sets(self):
        rules = [make_rule('a', owner=self.shared_owner), make_rule('b', owner=self.private_owner)]
        for index in range(3):
            owner = make_user(f'private-{index}')
            UserProfile.objects.create(user=owner, rule_set_mode='private')
            rules.append(make_rule(f'c{index}', owner=owner))
            self.log(f'private:{owner.pk}', rules[-1].pk)
        loaded = list(_rules(*rules))
        with self.assertNumQueries(1):
            counts = rule_log_counts(loaded)
        self.assertEqual(sorted(counts.values()), [0, 0, 1, 1, 1])

    def test_both_analyses_of_one_log_count_once(self):
        rule = make_rule('a', owner=self.shared_owner)
        log = self.log('shared', rule.pk)
        store_cached_analysis(log, f'private:{self.shared_owner.pk}', rule_payload([[rule.pk]]))
        self.assertEqual(self.counts(rule), {rule.pk: 1})


class FreshnessTests(UsageBase):
    def setUp(self):
        super().setUp()
        self.rule = make_rule('a', owner=self.shared_owner)

    def test_unused_rule(self):
        self.assertEqual(self.counts(self.rule), {self.rule.pk: 0})

    def test_changed_content_does_not_count(self):
        log = self.log('shared', self.rule.pk)
        UploadedLog.objects.filter(pk=log.pk).update(content_hash='changed')
        self.assertEqual(self.counts(self.rule), {self.rule.pk: 0})

    def test_an_old_payload_format_does_not_count(self):
        log = self.log('shared', self.rule.pk)
        analysis = UploadedLogAnalysis.objects.get(upload=log)
        UploadedLogAnalysis.objects.filter(pk=analysis.pk).update(
            tag_summary={**analysis.tag_summary, 'format': -1},
        )
        self.assertEqual(self.counts(self.rule), {self.rule.pk: 0})

    def test_trashed_logs_do_not_count(self):
        log = self.log('shared', self.rule.pk)
        self.log('shared', self.rule.pk)
        UploadedLog.objects.filter(pk=log.pk).move_to_trash()
        self.assertEqual(self.counts(self.rule), {self.rule.pk: 1})


class LogsDecidingRulesTests(UsageBase):
    def test_every_rule_in_its_own_set(self):
        shared_rule = make_rule('a', owner=self.shared_owner)
        private_rule = make_rule('b', owner=self.private_owner)
        both = self.log('shared', shared_rule.pk)
        store_cached_analysis(both, self.private_key, rule_payload([[private_rule.pk]]))
        self.log('shared', shared_rule.pk, private_rule.pk)  # private_rule only counts in its own set
        never = make_uploaded_log('never', content='never', log_type='FRST')
        pks, unanalyzed = logs_deciding_rules([shared_rule.pk, private_rule.pk], UploadedLog.objects.live())
        self.assertEqual(pks, [both.pk])
        # Only missing shared analyses are reported (`never`): logs without one
        # in a helper's private set are most logs, and only that helper's get one.
        self.assertEqual(unanalyzed, 1)
        self.assertNotIn(never.pk, pks)

    def test_private_rules_report_no_unanalyzed_logs(self):
        private_rule = make_rule('b', owner=self.private_owner)
        decided = self.log(self.private_key, private_rule.pk)
        self.log('shared', private_rule.pk)
        self.assertEqual(logs_deciding_rules([private_rule.pk], UploadedLog.objects.live()), ([decided.pk], 0))

    def test_no_rules_keeps_every_candidate(self):
        log = self.log('shared')
        self.assertEqual(logs_deciding_rules([], UploadedLog.objects.live()), ([log.pk], 0))

    def test_first_decided_line(self):
        payload = {'lines': [{'line': 'a', 'rule_ids': [1]}, {'line': 'b', 'rule_ids': [2, 3]}]}
        self.assertEqual(first_decided_line(payload, [3]), 'b')
        self.assertEqual(first_decided_line(payload, [4]), None)
        self.assertEqual(first_decided_line(None, [1]), None)


class AnalysisWritesRuleHitsTests(UsageBase):
    """End to end: the stats recalculation stores the hits the analyzer credited."""

    def test_recalculation_counts_the_rule(self):
        rule = make_rule('C:\\evil.exe', owner=self.shared_owner, match_type=ClassificationRule.MATCH_SUBSTRING,
                         log_types=['FRST'])
        log = make_uploaded_log('amber-falcon', content='Scan result of Farbar Recovery Scan Tool\nC:\\evil.exe',
                                log_type='FRST')
        log.recalculate_analysis_stats()
        self.assertEqual(self.counts(rule), {rule.pk: 1})


class RulesPageUsageTests(UsageBase):
    def setUp(self):
        super().setUp()
        self.client.force_login(self.shared_owner)
        self.used = make_rule('used.exe', owner=self.shared_owner)
        self.unused = make_rule('unused.exe', owner=self.shared_owner)
        self.log('shared', self.used.pk)
        self.log('shared', self.used.pk)
        fact = Fact.objects.create(name='nvidia installed')
        FactRule.objects.create(owner=self.shared_owner, fact=fact, match_type='substring', source_text='NVIDIA')

    def page(self, **params):
        return self.client.get(reverse('rules'), {'filter': 'own', **params})

    def test_rows_show_the_count_and_link(self):
        content = self.page().content.decode()
        self.assertIn(f'href="{reverse("log_search")}?rules={self.used.pk}">decides 2 logs</a>', content)
        self.assertIn('decides no logs', content)
        self.assertIn("Delete this rule? It decides 2 logs as last analyzed.", content)

    def test_unused_filter_hides_used_and_fact_rules(self):
        response = self.page(usage='unused')
        listed = [rule.pk for rule in response.context['page_obj'].object_list]
        self.assertEqual(listed, [self.unused.pk])
        self.assertIn('usage=unused', response.context['extra_filter_query'])

    def test_most_used_sort(self):
        response = self.page(sort='usage')
        rules = list(response.context['page_obj'].object_list)
        self.assertEqual([rule.pk for rule in rules], [self.used.pk, self.unused.pk])
        self.assertEqual([rule.log_count for rule in rules], [2, 0])

    def test_fact_rules_filter_under_the_usage_sort_lists_them(self):
        from ..views.facts import FACT_STATUS_VALUE

        response = self.page(sort='usage', status=FACT_STATUS_VALUE)
        listed = list(response.context['page_obj'].object_list)
        self.assertEqual([rule.is_fact_rule for rule in listed], [True])

    def test_unused_filter_keeps_across_pages(self):
        for index in range(13):
            make_rule(f'more-{index}.exe', owner=self.shared_owner)
        content = self.page(usage='unused').content.decode()
        self.assertIn('usage=unused', content.split('class="pagination')[1])

    def test_queries_do_not_grow_with_the_rules_on_a_page(self):
        def count_queries():
            with CaptureQueriesContext(connection) as queries:
                self.page(filter='all')
            return len(queries)

        make_rule('private.exe', owner=self.private_owner)
        count_queries()  # the first request also fills caches
        few = count_queries()
        for index in range(4):
            make_rule(f'shared-{index}.exe', owner=self.shared_owner)
            make_rule(f'private-{index}.exe', owner=self.private_owner)
        self.assertEqual(count_queries(), few)

    def test_edit_page_shows_the_count(self):
        content = self.client.get(reverse('edit_rule', args=[self.used.pk])).content.decode()
        self.assertIn(f'?rules={self.used.pk}">decides 2 logs</a> as last analyzed', content)
        content = self.client.get(reverse('edit_rule', args=[self.unused.pk])).content.decode()
        self.assertIn('decides no logs as last analyzed', content)

    def test_add_page_shows_no_count(self):
        self.assertNotIn('id="ruleUsage"', self.client.get(reverse('add_rule')).content.decode())
