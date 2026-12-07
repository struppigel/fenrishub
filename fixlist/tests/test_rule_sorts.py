"""One table of rule sorts (rule_sorts) for the rules page and the token API:
both list the same rules in the same order, ties included."""

from django.db.models import Value
from django.urls import reverse
from django.utils import timezone

from ..models import ClassificationRule
from ..rule_sorts import RULE_SORTS, sort_rules
from ..rule_usage import without_hits
from ..upload_utils import store_cached_analysis
from .factories import make_rule, make_uploaded_log
from .test_llm_api_write import ApiWriteBase
from .test_uploaded_log_rule_hits import rule_payload


class RuleSortTests(ApiWriteBase):
    def setUp(self):
        super().setUp()
        # Rules that tie on every sort field but their text and status.
        self.rules = [
            make_rule(f'tie-{index}.exe', owner=self.admin, status=status)
            for index, status in enumerate(('B', 'P', 'B', 'C', 'B'))
        ]
        moment = timezone.now()
        ClassificationRule.objects.update(created_at=moment, updated_at=moment)
        log = make_uploaded_log('decided', content='decided', log_type='FRST')
        store_cached_analysis(log, 'shared', rule_payload([[self.rules[2].pk, self.rules[4].pk]]))
        self.client.force_login(self.admin)

    def page_order(self, sort):
        response = self.client.get(reverse('rules'), {'filter': 'own', 'sort': sort})
        return response, [rule.pk for rule in response.context['page_obj'].object_list]

    def api_order(self, sort):
        body = self.get('api_v1_rules', raw=self.admin_read_raw, data={'sort': sort, 'owner': 'root'}).json()
        return [row['rule_id'] for row in body['rules']]

    def test_page_and_api_agree_on_every_sort(self):
        for sort in RULE_SORTS:
            with self.subTest(sort=sort):
                _response, page = self.page_order(sort)
                self.assertEqual(page, self.api_order(sort))
                self.assertEqual(sorted(page), sorted(rule.pk for rule in self.rules))

    def test_ties_go_by_id(self):
        _response, page = self.page_order('recent')
        self.assertEqual(page, sorted(rule.pk for rule in self.rules))

    def test_usage_lists_the_used_rules_first(self):
        _response, page = self.page_order('usage')
        self.assertEqual(page[:2], [self.rules[2].pk, self.rules[4].pk])

    def test_unknown_sort_falls_back_to_recent(self):
        response, page = self.page_order('nope')
        self.assertEqual(response.context['sort'], 'recent')
        self.assertEqual(page, self.page_order('recent')[1])

    def test_unused_rules_are_not_counted_again(self):
        rules = sort_rules(without_hits(ClassificationRule.objects.all()), 'usage')
        self.assertIsInstance(rules.query.annotations['log_count'], Value)
        self.assertEqual(
            [rule.pk for rule in rules], [rule.pk for rule in self.rules if rule.pk not in (
                self.rules[2].pk, self.rules[4].pk,
            )],
        )
