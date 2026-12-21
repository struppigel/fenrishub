"""Bulk deletion on the rules page: own rules and fact rules for a helper,
everyone's for a superuser."""
from datetime import datetime, timezone
from unittest.mock import patch

from django.contrib.messages import get_messages
from django.test import TestCase
from django.urls import reverse

from ..models import ClassificationRule, Fact, FactRule, RuleTag, UserProfile
from .factories import make_rule, make_superuser, make_user


class BulkDeleteTestCase(TestCase):
    def setUp(self):
        self.alice = make_user("alice")
        self.bob = make_user("bob")
        self.fact = Fact.objects.create(name="Vendor tool present")
        self.client.login(username="alice", password="password123")

    def make_fact_rule(self, source_text, owner, **extra):
        return FactRule.objects.create(
            owner=owner, fact=self.fact, match_type=FactRule.MATCH_SUBSTRING, source_text=source_text, **extra
        )

    def login_superuser(self):
        admin = make_superuser()
        self.client.login(username="admin", password="password123")
        return admin

    def delete(self, *values, **extra):
        response = self.client.post(
            reverse("rules"), {"action": "delete_selected", "selected_rules": values, **extra},
        )
        self.assertEqual(response.status_code, 302)
        self.flashed = [str(message) for message in get_messages(response.wsgi_request)]
        return response


class DeleteSelectedTests(BulkDeleteTestCase):
    def test_deletes_own_rules_and_fact_rules_but_not_the_fact(self):
        first = make_rule("ONE", owner=self.alice)
        second = make_rule("TWO", owner=self.alice)
        second.tags.add(RuleTag.objects.create(name="BulkTag"))
        kept = make_rule("KEPT", owner=self.alice)
        fact_rule = self.make_fact_rule("vendor", self.alice)
        self.delete(f"rule-{first.pk}", f"rule-{second.pk}", f"fact-{fact_rule.pk}")
        self.assertEqual(list(ClassificationRule.objects.all()), [kept])
        self.assertFalse(FactRule.objects.exists())
        self.assertTrue(Fact.objects.filter(pk=self.fact.pk).exists())
        # Cascaded rows (the tag link) are not counted as rules.
        self.assertEqual(self.flashed, ["3 rules deleted."])

    def test_other_users_rules_are_skipped(self):
        own = make_rule("OWN", owner=self.alice)
        foreign = make_rule("FOREIGN", owner=self.bob)
        foreign_fact_rule = self.make_fact_rule("vendor", self.bob)
        self.delete(f"rule-{own.pk}", f"rule-{foreign.pk}", f"fact-{foreign_fact_rule.pk}")
        self.assertEqual(list(ClassificationRule.objects.all()), [foreign])
        self.assertEqual(list(FactRule.objects.all()), [foreign_fact_rule])
        self.assertEqual(self.flashed, [
            "1 rule deleted.", "2 selected rules skipped: already deleted or not yours.",
        ])

    def test_superuser_deletes_rules_of_several_owners(self):
        self.login_superuser()
        rules = [make_rule(f"R{i}-{owner}", owner=owner) for owner in (self.alice, self.bob) for i in range(2)]
        fact_rule = self.make_fact_rule("vendor", self.bob)
        with patch("fixlist.views.rules.invalidate_for_rule_owner") as invalidate:
            self.delete(*(f"rule-{rule.pk}" for rule in rules), f"fact-{fact_rule.pk}")
        self.assertFalse(ClassificationRule.objects.exists())
        self.assertFalse(FactRule.objects.exists())
        # Once per owner, not per rule.
        self.assertCountEqual([call.args[0] for call in invalidate.call_args_list], [self.alice, self.bob])

    def test_rule_and_fact_rule_ids_are_kept_apart(self):
        rule = make_rule("RULE", owner=self.alice, pk=900001)
        fact_rule = self.make_fact_rule("vendor", self.alice, pk=900001)
        self.delete("rule-900001")
        self.assertFalse(ClassificationRule.objects.filter(pk=rule.pk).exists())
        self.assertTrue(FactRule.objects.filter(pk=fact_rule.pk).exists())

    def test_malformed_and_unknown_values_delete_nothing(self):
        rule = make_rule("RULE", owner=self.alice)
        values = [str(rule.pk), f"tag-{rule.pk}", "rule-", "rule-x", "rule-" + "9" * 40, "rule-999999999"]
        self.delete(*values)
        self.assertTrue(ClassificationRule.objects.filter(pk=rule.pk).exists())
        self.assertEqual(self.flashed, [f"{len(values)} selected rules skipped: already deleted or not yours."])

    def test_empty_selection_is_refused(self):
        make_rule("RULE", owner=self.alice)
        self.delete()
        self.assertEqual(ClassificationRule.objects.count(), 1)
        self.assertEqual(self.flashed, ["Select at least one rule to delete."])

    def test_redirect_keeps_the_filters(self):
        rule = make_rule("RULE", owner=self.alice)
        query = "filter=own&status=B&q=abc&page=2"
        response = self.delete(f"rule-{rule.pk}", return_q=query)
        self.assertRedirects(response, f"{reverse('rules')}?{query}")

    def test_login_is_required(self):
        rule = make_rule("RULE", owner=self.alice)
        self.client.logout()
        self.client.post(reverse("rules"), {"action": "delete_selected", "selected_rules": f"rule-{rule.pk}"})
        self.assertTrue(ClassificationRule.objects.filter(pk=rule.pk).exists())


class SelectAllMatchingTests(BulkDeleteTestCase):
    def ids(self, **params):
        response = self.client.get(reverse("rules"), {**params, "select": "all"})
        self.assertEqual(response.status_code, 200)
        return response.json()["ids"]

    def test_covers_every_page_and_fact_rules(self):
        rules = [make_rule(f"RULE-{i}", owner=self.alice) for i in range(15)]
        fact_rule = self.make_fact_rule("vendor", self.alice)
        expected = [f"rule-{rule.pk}" for rule in rules] + [f"fact-{fact_rule.pk}"]
        self.assertCountEqual(self.ids(), expected)
        self.assertCountEqual(self.ids(page=2), expected)

    def test_follows_the_filters(self):
        tag = RuleTag.objects.create(name="BulkTag")
        hit = make_rule("NEEDLE here", owner=self.alice, status="B")
        hit.tags.add(tag)
        make_rule("other", owner=self.alice, status="C")
        for params in (
            {"status": "B"}, {"tags": tag.pk}, {"q": "NEEDLE", "status": "B"},
            {"q": "NEEDLE here", "search_mode": "line"}, {"q": str(hit.pk), "search_mode": "id"},
        ):
            with self.subTest(params):
                self.assertEqual(self.ids(**params), [f"rule-{hit.pk}"])
        self.assertEqual(self.ids(q="matches nothing"), [])

    def test_follows_the_creation_dates(self):
        old = make_rule("OLD", owner=self.alice)
        make_rule("NEW", owner=self.alice)
        ClassificationRule.objects.filter(pk=old.pk).update(created_at=datetime(2025, 3, 5, 12, tzinfo=timezone.utc))
        self.assertEqual(self.ids(created_from="2025-03-01", created_to="2025-03-31"), [f"rule-{old.pk}"])

    def test_usage_filter_and_sort(self):
        rule = make_rule("RULE", owner=self.alice)
        self.make_fact_rule("vendor", self.alice)
        # Both leave out fact rules, as the list does.
        self.assertEqual(self.ids(usage="unused"), [f"rule-{rule.pk}"])
        self.assertEqual(self.ids(sort="usage"), [f"rule-{rule.pk}"])

    def test_holds_only_rules_the_user_may_delete(self):
        own = make_rule("OWN", owner=self.alice)
        foreign = make_rule("FOREIGN", owner=self.bob)
        foreign_fact_rule = self.make_fact_rule("vendor", self.bob)
        self.assertEqual(self.ids(filter="all"), [f"rule-{own.pk}"])
        self.assertEqual(self.ids(filter="others"), [])
        self.assertEqual(self.ids(q=str(foreign.pk), search_mode="id"), [])
        UserProfile.objects.update_or_create(user=self.alice, defaults={"force_private_rule_set": True})
        self.assertEqual(self.ids(filter="all"), [f"rule-{own.pk}"])
        self.login_superuser()
        self.assertCountEqual(
            self.ids(filter="all"), [f"rule-{own.pk}", f"rule-{foreign.pk}", f"fact-{foreign_fact_rule.pk}"],
        )


class BulkControlsTests(BulkDeleteTestCase):
    def setUp(self):
        super().setUp()
        self.own = make_rule("OWN", owner=self.alice)
        self.foreign = make_rule("FOREIGN", owner=self.bob)
        self.own_fact_rule = self.make_fact_rule("vendor", self.alice)

    def page(self, **params):
        return self.client.get(reverse("rules"), params)

    def test_own_tab_counts_the_matching_rules(self):
        response = self.page()
        self.assertContains(response, ">select all 2 matching</button>")
        self.assertContains(response, f'value="rule-{self.own.pk}"')
        self.assertContains(response, f'value="fact-{self.own_fact_rule.pk}"')

    def test_all_tab_has_checkboxes_on_own_rules_only(self):
        response = self.page(filter="all")
        self.assertContains(response, ">select all matching</button>")
        self.assertContains(response, f'value="rule-{self.own.pk}"')
        self.assertNotContains(response, f'value="rule-{self.foreign.pk}"')

    def test_others_tab_is_only_selectable_for_a_superuser(self):
        self.assertNotContains(self.page(filter="others"), "bulkRulesForm")
        self.login_superuser()
        response = self.page(filter="others")
        self.assertContains(response, 'id="bulkRulesForm"')
        self.assertContains(response, f'value="rule-{self.foreign.pk}"')

    def test_empty_list_has_no_bulk_controls(self):
        self.assertNotContains(self.page(q="matches nothing"), "bulkRulesForm")
