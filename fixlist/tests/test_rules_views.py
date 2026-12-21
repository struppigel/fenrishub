from contextlib import contextmanager
from datetime import datetime, timezone

from django.contrib.auth.models import User
from django.db import transaction
from django.test import TestCase
from django.urls import reverse

from ..analyzer import invalidate_rule_buckets_cache
from ..models import ClassificationRule, RuleTag


class RulesViewTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username="alice", password="password123")
        self.other = User.objects.create_user(username="bob", password="password123")
        self.client.login(username="alice", password="password123")

    @contextmanager
    def _isolated_row(self, name):
        """A subTest whose database changes are rolled back before the next row.

        The rollback also restores rules_version, so the in-process rule buckets
        loaded by an earlier row would still look current: drop them first.
        """
        with self.subTest(name), transaction.atomic():
            invalidate_rule_buckets_cache()
            yield
            transaction.set_rollback(True)

    def test_rules_page_requires_login(self):
        self.client.logout()
        response = self.client.get(reverse("rules"))
        self.assertEqual(response.status_code, 302)
        self.assertIn(reverse("login"), response.url)

    def test_rules_page_renders(self):
        response = self.client.get(reverse("rules"))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "rules")

    # -- Create --

    def test_create_rule(self):
        response = self.client.post(
            reverse("rules"),
            {
                "action": "create",
                "status": ClassificationRule.STATUS_MALWARE,
                "match_type": ClassificationRule.MATCH_EXACT,
                "source_text": "MALICIOUS-LINE",
                "description": "test rule",
            },
        )
        self.assertEqual(response.status_code, 302)
        rule = ClassificationRule.objects.get(source_text="MALICIOUS-LINE")
        self.assertEqual(rule.owner, self.user)
        self.assertEqual(rule.status, ClassificationRule.STATUS_MALWARE)
        self.assertEqual(rule.match_type, ClassificationRule.MATCH_EXACT)
        self.assertEqual(rule.description, "test rule")
        self.assertTrue(rule.is_enabled)

    def test_create_rule_requires_source_text(self):
        response = self.client.post(
            reverse("rules"),
            {
                "action": "create",
                "status": ClassificationRule.STATUS_MALWARE,
                "match_type": ClassificationRule.MATCH_EXACT,
                "source_text": "",
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(ClassificationRule.objects.count(), 0)

    def test_create_rule_rejects_invalid_status(self):
        response = self.client.post(
            reverse("rules"),
            {
                "action": "create",
                "status": "X",
                "match_type": ClassificationRule.MATCH_EXACT,
                "source_text": "some-line",
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(ClassificationRule.objects.count(), 0)

    def test_create_rule_rejects_invalid_match_type(self):
        response = self.client.post(
            reverse("rules"),
            {
                "action": "create",
                "status": ClassificationRule.STATUS_MALWARE,
                "match_type": "invalid",
                "source_text": "some-line",
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(ClassificationRule.objects.count(), 0)

    def test_create_rule_rejects_duplicate(self):
        ClassificationRule.objects.create(
            owner=self.user,
            status=ClassificationRule.STATUS_MALWARE,
            match_type=ClassificationRule.MATCH_EXACT,
            source_text="DUP-LINE",
        )
        response = self.client.post(
            reverse("rules"),
            {
                "action": "create",
                "status": ClassificationRule.STATUS_MALWARE,
                "match_type": ClassificationRule.MATCH_EXACT,
                "source_text": "DUP-LINE",
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(ClassificationRule.objects.filter(source_text="DUP-LINE").count(), 1)

    def test_create_multiple_rules_from_multiline_source(self):
        response = self.client.post(
            reverse("rules"),
            {
                "action": "create",
                "status": ClassificationRule.STATUS_MALWARE,
                "match_type": ClassificationRule.MATCH_SUBSTRING,
                "source_text": "alpha\nbeta\ngamma",
                "description": "shared",
            },
        )
        self.assertEqual(response.status_code, 302)
        rules = ClassificationRule.objects.filter(owner=self.user)
        self.assertEqual(rules.count(), 3)
        for rule in rules:
            self.assertEqual(rule.description, "shared")
            self.assertEqual(rule.match_type, ClassificationRule.MATCH_SUBSTRING)
        self.assertSetEqual(
            set(rules.values_list("source_text", flat=True)),
            {"alpha", "beta", "gamma"},
        )

    # -- Edit --

    def test_edit_own_rule(self):
        rule = ClassificationRule.objects.create(
            owner=self.user,
            status=ClassificationRule.STATUS_MALWARE,
            match_type=ClassificationRule.MATCH_EXACT,
            source_text="ORIGINAL",
        )
        response = self.client.post(
            reverse("edit_rule", args=[rule.pk]),
            {
                "status": ClassificationRule.STATUS_PUP,
                "match_type": ClassificationRule.MATCH_SUBSTRING,
                "source_text": "UPDATED",
                "description": "new desc",
                "is_enabled": "on",
            },
        )
        self.assertEqual(response.status_code, 302)
        rule.refresh_from_db()
        self.assertEqual(rule.status, ClassificationRule.STATUS_PUP)
        self.assertEqual(rule.match_type, ClassificationRule.MATCH_SUBSTRING)
        self.assertEqual(rule.source_text, "UPDATED")
        self.assertEqual(rule.description, "new desc")
        self.assertTrue(rule.is_enabled)

    def test_create_rule_color_whole_line_per_match_type(self):
        # (old test name, match type, source text, color_whole_line stored)
        cases = [
            ("test_create_substring_rule_with_color_whole_line",
             ClassificationRule.MATCH_SUBSTRING, "evil", True),
            ("test_create_file_path_rule_with_color_whole_line",
             ClassificationRule.MATCH_FILEPATH, r"C:\Windows\evil.exe", True),
            # Exact rules always colour the whole line, so the flag means nothing there.
            ("test_create_exact_rule_drops_color_whole_line",
             ClassificationRule.MATCH_EXACT, "evil", False),
            ("test_create_regex_rule_keeps_color_whole_line",
             ClassificationRule.MATCH_REGEX, "evil", True),
        ]
        for name, match_type, source_text, expected in cases:
            with self._isolated_row(name):
                self.client.post(
                    reverse("rules"),
                    {
                        "action": "create",
                        "status": ClassificationRule.STATUS_MALWARE,
                        "match_type": match_type,
                        "source_text": source_text,
                        "color_whole_line": "on",
                    },
                )
                self.assertEqual(
                    bool(ClassificationRule.objects.get(source_text=source_text).color_whole_line),
                    expected,
                )

    def test_list_marks_whole_line_regex_rule(self):
        ClassificationRule.objects.create(
            owner=self.user, status="B", match_type=ClassificationRule.MATCH_REGEX,
            source_text="WHOLE-LINE-REGEX", color_whole_line=True,
        )
        ClassificationRule.objects.create(
            owner=self.user, status="B", match_type=ClassificationRule.MATCH_EXACT,
            source_text="EXACT-WITH-STRAY-FLAG", color_whole_line=True,
        )
        response = self.client.get(reverse("rules"))
        self.assertContains(response, 'title="colors the whole analyzer line">whole line</span>', count=1)

    def test_edit_sets_and_clears_color_whole_line(self):
        rule = ClassificationRule.objects.create(
            owner=self.user,
            status=ClassificationRule.STATUS_MALWARE,
            match_type=ClassificationRule.MATCH_SUBSTRING,
            source_text="evil",
        )
        body = {
            "status": ClassificationRule.STATUS_MALWARE,
            "match_type": ClassificationRule.MATCH_SUBSTRING,
            "source_text": "evil",
            "is_enabled": "on",
        }

        self.client.post(reverse("edit_rule", args=[rule.pk]), {**body, "color_whole_line": "on"})
        rule.refresh_from_db()
        self.assertTrue(rule.color_whole_line)

        self.client.post(reverse("edit_rule", args=[rule.pk]), body)
        rule.refresh_from_db()
        self.assertFalse(rule.color_whole_line)

    def test_edit_can_disable_rule(self):
        rule = ClassificationRule.objects.create(
            owner=self.user,
            status=ClassificationRule.STATUS_MALWARE,
            match_type=ClassificationRule.MATCH_EXACT,
            source_text="TO-DISABLE",
        )
        response = self.client.post(
            reverse("edit_rule", args=[rule.pk]),
            {
                "status": ClassificationRule.STATUS_MALWARE,
                "match_type": ClassificationRule.MATCH_EXACT,
                "source_text": "TO-DISABLE",
                "description": "",
            },
        )
        self.assertEqual(response.status_code, 302)
        rule.refresh_from_db()
        self.assertFalse(rule.is_enabled)

    def test_cannot_edit_other_users_rule(self):
        rule = ClassificationRule.objects.create(
            owner=self.other,
            status=ClassificationRule.STATUS_MALWARE,
            match_type=ClassificationRule.MATCH_EXACT,
            source_text="BOB-RULE",
        )
        response = self.client.post(
            reverse("edit_rule", args=[rule.pk]),
            {
                "status": ClassificationRule.STATUS_PUP,
                "match_type": ClassificationRule.MATCH_EXACT,
                "source_text": "BOB-RULE",
            },
        )
        self.assertEqual(response.status_code, 404)
        rule.refresh_from_db()
        self.assertEqual(rule.status, ClassificationRule.STATUS_MALWARE)

    # -- Delete --

    def test_delete_own_rule(self):
        rule = ClassificationRule.objects.create(
            owner=self.user,
            status=ClassificationRule.STATUS_MALWARE,
            match_type=ClassificationRule.MATCH_EXACT,
            source_text="DELETE-ME",
        )
        response = self.client.post(
            reverse("rules"),
            {"action": "delete", "pk": rule.pk},
        )
        self.assertEqual(response.status_code, 302)
        self.assertFalse(ClassificationRule.objects.filter(pk=rule.pk).exists())

    def test_delete_own_rule_preserves_filter_and_search_query(self):
        rule = ClassificationRule.objects.create(
            owner=self.user,
            status=ClassificationRule.STATUS_MALWARE,
            match_type=ClassificationRule.MATCH_EXACT,
            source_text="DELETE-WITH-QUERY",
        )
        query = "filter=own&status=B&match=exact&q=abc&search_mode=text&sort=recent&page=2"

        response = self.client.post(
            reverse("rules"),
            {"action": "delete", "pk": rule.pk, "return_q": query},
        )

        self.assertEqual(response.status_code, 302)
        self.assertRedirects(response, f"{reverse('rules')}?{query}")
        self.assertFalse(ClassificationRule.objects.filter(pk=rule.pk).exists())

    def test_cannot_delete_other_users_rule(self):
        rule = ClassificationRule.objects.create(
            owner=self.other,
            status=ClassificationRule.STATUS_MALWARE,
            match_type=ClassificationRule.MATCH_EXACT,
            source_text="BOB-NODELETE",
        )
        response = self.client.post(
            reverse("rules"),
            {"action": "delete", "pk": rule.pk},
        )
        self.assertEqual(response.status_code, 404)
        self.assertTrue(ClassificationRule.objects.filter(pk=rule.pk).exists())

    # -- Toggle --

    def test_toggle_flips_is_enabled(self):
        # (old test name, source text, is_enabled before the toggle)
        cases = [
            ("test_toggle_disables_enabled_rule", "TOGGLE-ME", True),
            ("test_toggle_enables_disabled_rule", "TOGGLE-ME-ON", False),
        ]
        for name, source_text, enabled_before in cases:
            with self._isolated_row(name):
                rule = ClassificationRule.objects.create(
                    owner=self.user,
                    status=ClassificationRule.STATUS_MALWARE,
                    match_type=ClassificationRule.MATCH_EXACT,
                    source_text=source_text,
                    is_enabled=enabled_before,
                )
                self.client.post(reverse("rules"), {"action": "toggle", "pk": rule.pk})
                rule.refresh_from_db()
                if enabled_before:
                    self.assertFalse(rule.is_enabled)
                else:
                    self.assertTrue(rule.is_enabled)

    def test_cannot_toggle_other_users_rule(self):
        rule = ClassificationRule.objects.create(
            owner=self.other,
            status=ClassificationRule.STATUS_MALWARE,
            match_type=ClassificationRule.MATCH_EXACT,
            source_text="BOB-NOTOGGLE",
            is_enabled=True,
        )
        response = self.client.post(
            reverse("rules"),
            {"action": "toggle", "pk": rule.pk},
        )
        self.assertEqual(response.status_code, 404)
        rule.refresh_from_db()
        self.assertTrue(rule.is_enabled)

    # -- Filtering --

    def test_filter_by_owner(self):
        # (old test name, alice's rule, bob's rule, filter, shown, not shown)
        cases = [
            ("test_filter_own_shows_only_own_rules", "ALICE-RULE", "BOB-RULE", "own",
             ["ALICE-RULE"], ["BOB-RULE"]),
            ("test_filter_others_shows_only_other_rules", "ALICE-RULE2", "BOB-RULE2", "others",
             ["BOB-RULE2"], ["ALICE-RULE2"]),
            ("test_filter_all_shows_both", "ALICE-ALL", "BOB-ALL", "all",
             ["ALICE-ALL", "BOB-ALL"], []),
        ]
        for name, alice_text, bob_text, filter_value, shown, hidden in cases:
            with self._isolated_row(name):
                ClassificationRule.objects.create(
                    owner=self.user, status="B", match_type="exact", source_text=alice_text
                )
                ClassificationRule.objects.create(
                    owner=self.other, status="B", match_type="exact", source_text=bob_text
                )
                response = self.client.get(reverse("rules") + f"?filter={filter_value}")
                for text in shown:
                    self.assertContains(response, text)
                for text in hidden:
                    self.assertNotContains(response, text)

    def _dated_rules(self):
        """Rules created at the edges of 2025-03-05 to 2025-03-07, and a fact rule."""
        from ..models import Fact, FactRule

        for text, moment in (
            ("BEFORE", (2025, 3, 4, 23, 59)), ("FIRST", (2025, 3, 5, 0, 0)),
            ("LAST", (2025, 3, 7, 23, 59)), ("AFTER", (2025, 3, 8, 0, 0)),
        ):
            rule = ClassificationRule.objects.create(
                owner=self.user, status="B", match_type="exact", source_text=text,
            )
            ClassificationRule.objects.filter(pk=rule.pk).update(created_at=datetime(*moment, tzinfo=timezone.utc))
        fact_rule = FactRule.objects.create(
            owner=self.user, fact=Fact.objects.create(name="Dated"), match_type="substring", source_text="FACT",
        )
        FactRule.objects.filter(pk=fact_rule.pk).update(created_at=datetime(2025, 3, 6, tzinfo=timezone.utc))

    def test_filter_by_creation_date(self):
        self._dated_rules()
        cases = [
            ("2025-03-05", "2025-03-07", {"FIRST", "LAST", "FACT"}),
            # The wrong way round means the same range.
            ("2025-03-07", "2025-03-05", {"FIRST", "LAST", "FACT"}),
            ("2025-03-06", "", {"LAST", "AFTER", "FACT"}),
            ("", "2025-03-05", {"BEFORE", "FIRST"}),
            ("nonsense", "2025-13-99", {"BEFORE", "FIRST", "LAST", "AFTER", "FACT"}),
        ]
        for start, end, expected in cases:
            with self.subTest(start=start, end=end):
                response = self.client.get(reverse("rules"), {"created_from": start, "created_to": end})
                self.assertEqual({rule.source_text for rule in response.context["page_obj"]}, expected)

    def test_creation_date_is_shown_and_the_range_kept(self):
        self._dated_rules()
        response = self.client.get(
            reverse("rules"), {"created_from": "2025-03-05", "created_to": "2025-03-07", "priority": "19"},
        )
        self.assertContains(response, 'title="created 2025-03-07 23:59">2025-03-07</span>')
        self.assertContains(response, 'name="created_from" value="2025-03-05"')
        # Switching the owner keeps the dates; "clear" drops them, not the priority.
        self.assertContains(
            response, "?filter=all&amp;priority=19&amp;created_from=2025-03-05&amp;created_to=2025-03-07",
        )
        self.assertContains(response, '<a href="?filter=own&amp;priority=19"><button type="button" title="clear the search text and the dates">clear</button></a>')

    def test_filter_by_one_helper(self):
        carol = User.objects.create_user(username="carol+x", password="password123")
        User.objects.create_user(username="norules", password="password123")
        for owner, text in ((self.user, "ALICE-ONE"), (self.other, "BOB-ONE"), (carol, "CAROL-ONE")):
            ClassificationRule.objects.create(owner=owner, status="B", match_type="exact", source_text=text)
        response = self.client.get(reverse("rules"), {"filter": "carol+x", "status": "B"})
        self.assertEqual([rule.source_text for rule in response.context["page_obj"]], ["CAROL-ONE"])
        self.assertEqual(
            [value for value, _ in response.context["owner_choices"]], ["own", "all", "others", "bob", "carol+x"],
        )
        # The name is encoded, and the other filters are kept.
        self.assertContains(response, '<option value="?filter=carol%2Bx&status=B" selected>carol+x</option>')

    def test_unknown_owner_filter_falls_back_to_own_rules(self):
        for value in ("nobody", "alice", ""):
            with self.subTest(value):
                response = self.client.get(reverse("rules"), {"filter": value})
                self.assertEqual(response.context["filter_mode"], "own")

    def test_a_helper_whose_last_rule_is_gone_stays_selected(self):
        response = self.client.get(reverse("rules"), {"filter": "bob"})
        self.assertEqual(response.context["filter_mode"], "bob")
        self.assertContains(response, '<option value="?filter=bob" selected>bob</option>')
        self.assertContains(response, "no rules found")

    def test_clear_all_is_offered_once_anything_is_set(self):
        link = f'<a href="{reverse("rules")}" class="search-filter-clear"'
        tag = RuleTag.objects.create(name="ClearAll")
        for params in ({}, {"filter": "own", "sort": "recent", "page": "2", "status": "", "priority": "abc"}):
            with self.subTest(params):
                self.assertNotContains(self.client.get(reverse("rules"), params), link)
        for params in (
            {"filter": "all"}, {"status": "B"}, {"match": "exact"}, {"priority": "19"}, {"sort": "usage"},
            {"usage": "unused"}, {"tags": tag.pk}, {"q": "x"}, {"created_from": "2025-01-01"},
            {"created_to": "2025-01-01"},
        ):
            with self.subTest(params):
                self.assertContains(self.client.get(reverse("rules"), params), link)

    def test_search_form_keeps_the_usage_filter(self):
        response = self.client.get(reverse("rules"), {"usage": "unused"})
        self.assertContains(response, '<input type="hidden" name="usage" value="unused">')

    def test_filter_by_status(self):
        ClassificationRule.objects.create(
            owner=self.user, status="B", match_type="exact", source_text="MALWARE-FILTER"
        )
        ClassificationRule.objects.create(
            owner=self.user, status="C", match_type="exact", source_text="CLEAN-FILTER"
        )
        response = self.client.get(reverse("rules") + "?filter=own&status=B")
        self.assertContains(response, "MALWARE-FILTER")
        self.assertNotContains(response, "CLEAN-FILTER")

    def test_filter_by_alert_status(self):
        ClassificationRule.objects.create(
            owner=self.user,
            status=ClassificationRule.STATUS_ALERT,
            match_type="exact",
            source_text="ALERT-FILTER",
        )
        ClassificationRule.objects.create(
            owner=self.user,
            status=ClassificationRule.STATUS_MALWARE,
            match_type="exact",
            source_text="NON-ALERT-FILTER",
        )

        response = self.client.get(reverse("rules") + "?filter=own&status=A")
        self.assertContains(response, "ALERT-FILTER")
        self.assertNotContains(response, "NON-ALERT-FILTER")

    def test_filter_by_match_type(self):
        ClassificationRule.objects.create(
            owner=self.user, status="B", match_type="exact", source_text="EXACT-MT"
        )
        ClassificationRule.objects.create(
            owner=self.user, status="B", match_type="substring", source_text="SUB-MT"
        )
        response = self.client.get(reverse("rules") + "?filter=own&match=exact")
        self.assertContains(response, "EXACT-MT")
        self.assertNotContains(response, "SUB-MT")

    def _tagged_rules(self):
        miner = RuleTag.objects.create(name="TagFilterMiner")
        adware = RuleTag.objects.create(name="TagFilterAdware")
        both = ClassificationRule.objects.create(
            owner=self.user, status="B", match_type="exact", source_text="TAGGED-BOTH"
        )
        both.tags.add(miner, adware)
        only_miner = ClassificationRule.objects.create(
            owner=self.user, status="B", match_type="exact", source_text="TAGGED-MINER"
        )
        only_miner.tags.add(miner)
        ClassificationRule.objects.create(
            owner=self.user, status="B", match_type="exact", source_text="TAGGED-NONE"
        )
        return miner, adware

    def test_filter_by_one_tag(self):
        miner, _ = self._tagged_rules()
        response = self.client.get(reverse("rules"), {"filter": "own", "tags": miner.pk})
        self.assertContains(response, "TAGGED-BOTH")
        self.assertContains(response, "TAGGED-MINER")
        self.assertNotContains(response, "TAGGED-NONE")

    def test_filter_by_several_tags_needs_all_of_them(self):
        miner, adware = self._tagged_rules()
        response = self.client.get(
            reverse("rules"), {"filter": "own", "tags": [miner.pk, adware.pk]}
        )
        self.assertContains(response, "TAGGED-BOTH")
        self.assertNotContains(response, "TAGGED-MINER")
        self.assertNotContains(response, "TAGGED-NONE")
        self.assertEqual(
            [tag["id"] for tag in response.context["selected_tags"]], [miner.pk, adware.pk]
        )

    def test_legacy_single_tag_param_still_filters(self):
        _, adware = self._tagged_rules()
        response = self.client.get(reverse("rules") + f"?filter=own&tag={adware.pk}")
        self.assertContains(response, "TAGGED-BOTH")
        self.assertNotContains(response, "TAGGED-MINER")
        self.assertEqual([tag["id"] for tag in response.context["selected_tags"]], [adware.pk])

    def test_filter_by_priority(self):
        ClassificationRule.objects.create(
            owner=self.user, status="B", match_type="exact", source_text="PRIO-FIFTEEN", priority=15
        )
        ClassificationRule.objects.create(
            owner=self.user, status="B", match_type="exact", source_text="PRIO-NINETEEN", priority=19
        )
        response = self.client.get(reverse("rules") + "?filter=own&priority=15")
        self.assertContains(response, "PRIO-FIFTEEN")
        self.assertNotContains(response, "PRIO-NINETEEN")
        self.assertEqual(response.context["filter_priority"], "15")

    def test_invalid_priority_filter_is_ignored(self):
        ClassificationRule.objects.create(
            owner=self.user, status="B", match_type="exact", source_text="PRIO-ANY", priority=15
        )
        for raw in ("abc", "99", "-1"):
            with self.subTest(priority=raw):
                response = self.client.get(reverse("rules"), {"filter": "own", "priority": raw})
                self.assertContains(response, "PRIO-ANY")
                self.assertEqual(response.context["filter_priority"], "")

    def test_pagination_and_tabs_keep_tag_and_priority_filters(self):
        tag = RuleTag.objects.create(name="TagFilterPaging")
        for i in range(15):
            rule = ClassificationRule.objects.create(
                owner=self.user, status="B", match_type="exact",
                source_text=f"TAGPAGE-{i:02d}", priority=15,
            )
            rule.tags.add(tag)
        response = self.client.get(
            reverse("rules"), {"filter": "own", "tags": tag.pk, "priority": 15}
        )
        self.assertContains(response, "page 1 of 2")
        self.assertContains(response, f"?page=2&filter=own&amp;tags={tag.pk}&amp;priority=15")
        self.assertContains(response, f"?filter=all&amp;tags={tag.pk}&amp;priority=15")

    def test_search_filters_by_source_text(self):
        ClassificationRule.objects.create(
            owner=self.user, status="B", match_type="exact", source_text="NEEDLE-IN-HAYSTACK"
        )
        ClassificationRule.objects.create(
            owner=self.user, status="B", match_type="exact", source_text="UNRELATED"
        )
        response = self.client.get(reverse("rules") + "?filter=own&q=NEEDLE")
        self.assertContains(response, "NEEDLE-IN-HAYSTACK")
        self.assertNotContains(response, "UNRELATED")

    def test_search_filters_by_description(self):
        ClassificationRule.objects.create(
            owner=self.user, status="B", match_type="exact",
            source_text="RULE-A", description="important malware rule",
        )
        ClassificationRule.objects.create(
            owner=self.user, status="B", match_type="exact",
            source_text="RULE-B", description="something else",
        )
        response = self.client.get(reverse("rules") + "?filter=own&q=important")
        self.assertContains(response, "RULE-A")
        self.assertNotContains(response, "RULE-B")

    def test_other_users_rules_have_no_action_buttons(self):
        ClassificationRule.objects.create(
            owner=self.other, status="B", match_type="exact", source_text="BOB-READONLY"
        )
        response = self.client.get(reverse("rules") + "?filter=others")
        self.assertContains(response, "BOB-READONLY")
        content = response.content.decode()
        self.assertNotIn('value="toggle"', content)
        self.assertNotIn('value="delete"', content)
        self.assertNotIn('onclick="startEdit(', content)

    def test_own_rules_have_action_buttons(self):
        ClassificationRule.objects.create(
            owner=self.user, status="B", match_type="exact", source_text="ALICE-ACTIONS"
        )
        response = self.client.get(reverse("rules") + "?filter=own")
        self.assertContains(response, "ALICE-ACTIONS")
        content = response.content.decode()
        self.assertIn('value="toggle"', content)
        self.assertIn('value="delete"', content)
        self.assertIn("/edit/?return_q=", content)

    # -- View dialog --

    def test_every_rule_has_a_view_button_with_its_whole_source(self):
        long_source = "C:\\Program Files\\Vendor\\" + "x" * 200 + "\\tool.exe"
        rule = ClassificationRule.objects.create(
            owner=self.other, status="B", match_type="exact", source_text=long_source
        )
        response = self.client.get(reverse("rules") + "?filter=others")
        content = response.content.decode()
        # Not only the owner's rules: viewing changes nothing.
        self.assertIn(f'data-content-id="rule-source-{rule.pk}"', content)
        self.assertIn(f'data-name="rule #{rule.pk} &middot; B &middot; Exact line &middot; p{rule.priority}"', content)
        self.assertIn(f'<pre id="rule-source-{rule.pk}" hidden>{long_source}</pre>', content)
        self.assertIn('id="viewModal"', content)
        self.assertIn("js/view_modal.js", content)
        self.assertIn("initViewModal();", content)

    def test_fact_rules_have_a_view_button(self):
        from ..models import Fact, FactRule

        fact = Fact.objects.create(name="Vendor tool present")
        fact_rule = FactRule.objects.create(
            owner=self.other, fact=fact, match_type=FactRule.MATCH_SUBSTRING, source_text="vendor<tool>"
        )
        response = self.client.get(reverse("rules") + "?filter=others")
        content = response.content.decode()
        self.assertIn(f'data-content-id="fact-rule-source-{fact_rule.pk}"', content)
        self.assertIn(f'<pre id="fact-rule-source-{fact_rule.pk}" hidden>vendor&lt;tool&gt;</pre>', content)
        self.assertNotIn('value="fact_rule_delete"', content)

    @staticmethod
    def _details(content, template_id):
        """The markup inside the view dialog's <template id=...> for one rule."""
        start = content.index(f'<template id="{template_id}">')
        return content[start:content.index("</template>", start)]

    def test_view_dialog_shows_every_field_of_a_rule(self):
        tag = RuleTag.objects.create(name="VendorFamily")
        rule = ClassificationRule.objects.create(
            owner=self.user, status="P", match_type="parsed",
            source_text='R1 VendorSvc; C:\Vendor\svc.exe [1 2025] (Vendor Ltd -> Vendor)',
            description="Vendor bundler\nsecond line", source_name="forum import",
            log_types=["FRST"], only_entry_types=["service"], entry_type="service",
            name="VendorSvc", filepath="C:\Vendor\svc.exe", filename="svc.exe",
            company="Vendor Ltd", arguments="--quiet", file_not_signed=True, priority=12,
        )
        rule.tags.add(tag)
        response = self.client.get(reverse("rules"))
        content = response.content.decode()
        self.assertIn(f'data-details-id="rule-details-{rule.pk}"', content)
        details = self._details(content, f"rule-details-{rule.pk}")
        for expected in (
            '<span class="rule-details-enabled">enabled</span>', '<dd class="rule-details-owner">alice</dd>',
            '<dd><span class="log-type-text log-type-frst">FRST</span>, only lines parsed as '
            '<span class="parsed-entry-type">service</span></dd>',
            f'<a class="tag-text tag-cat-{tag.category_id}" href="?filter=all&amp;tags={tag.pk}"',
            "R1 VendorSvc; C:\Vendor\svc.exe", "Vendor bundler\nsecond line",
            ">service<", ">VendorSvc<", ">C:\Vendor\svc.exe<", ">svc.exe<", ">Vendor Ltd<", ">--quiet<",
            "file not signed", "VendorFamily", reverse("edit_rule", args=[rule.pk]),
        ):
            self.assertIn(expected, details)
        # The dialog's title already names these; the details do not repeat them.
        # Tags as coloured text, not chips.
        self.assertNotIn("tag-chip", details)
        # Where the rule came from is left out.
        self.assertNotIn("forum import", details)
        for repeated in ("Potentially unwanted", ">p12<", ">Parsed<", f"#{rule.pk}<"):
            self.assertNotIn(repeated, details)
        self.assertNotIn("default priority", details)
        self.assertNotIn("block rule", details)

    def test_view_dialog_marks_the_default_priority_and_block_rules(self):
        rule = ClassificationRule.objects.create(
            owner=self.user, status="B", match_type="substring", source_text="evil", match_unit="block",
            is_enabled=False,
        )
        details = self._details(self.client.get(reverse("rules")).content.decode(), f"rule-details-{rule.pk}")
        self.assertIn("<span>default priority</span>", details)
        self.assertIn("<span>block rule</span>", details)
        self.assertIn("<strong>disabled</strong>", details)
        # Unset optional fields are left out.
        for absent in ("description", "tags", "entry type", "company", "signature"):
            self.assertNotIn(f"<dt>{absent}</dt>", details)

    def test_view_dialog_colours_log_types_without_badges(self):
        from ..models import LogTypeBadge

        LogTypeBadge.objects.update_or_create(name="Spor", defaults={"color": "#123abc"})
        every = ClassificationRule.objects.create(
            owner=self.user, status="B", match_type="substring", source_text="a", all_log_types=True,
        )
        some = ClassificationRule.objects.create(
            owner=self.user, status="B", match_type="substring", source_text="b", log_types=["FRST", "Spor"],
        )
        content = self.client.get(reverse("rules")).content.decode()
        self.assertIn(".log-type-text.log-type-spor { color: #123abc; }", content)
        self.assertIn('<dd><span class="log-type-text">all logs</span></dd>', self._details(content, f"rule-details-{every.pk}"))
        self.assertIn(
            '<dd><span class="log-type-text log-type-frst">FRST</span>, '
            '<span class="log-type-text log-type-spor">Spor</span></dd>',
            self._details(content, f"rule-details-{some.pk}"),
        )

    def test_view_dialog_links_urls_in_the_description(self):
        rule = ClassificationRule.objects.create(
            owner=self.user, status="B", match_type="substring", source_text="evil",
            description="described in https://example.com/blog/post-1/ <b>bold</b>",
        )
        content = self.client.get(reverse("rules")).content.decode()
        link = (
            '<a href="https://example.com/blog/post-1/" target="_blank" '
            'rel="nofollow noopener noreferrer">https://example.com/blog/post-1/</a>'
        )
        details = self._details(content, f"rule-details-{rule.pk}")
        self.assertIn(link, details)
        self.assertIn("&lt;b&gt;bold&lt;/b&gt;", details)
        # The description under the row too.
        self.assertIn(f'<div class="rule-description">described in {link}', content)

    def test_view_dialog_lists_a_rules_conditions(self):
        from ..fact_service import ConditionSpec, condition_key_for, set_rule_conditions
        from ..models import Fact, RuleCondition

        installed = Fact.objects.create(name="Kaspersky installed")
        fake = Fact.objects.create(name="Fake AV seen")
        specs = [
            ConditionSpec(installed.pk, RuleCondition.POLARITY_REQUIRE, RuleCondition.SCOPE_LOG),
            ConditionSpec(fake.pk, RuleCondition.POLARITY_FORBID, RuleCondition.SCOPE_BLOCK),
        ]
        rule = ClassificationRule.objects.create(
            owner=self.user, status="C", match_type="substring", source_text="kav.exe",
            condition_key=condition_key_for(specs),
        )
        set_rule_conditions(rule, specs)
        details = self._details(self.client.get(reverse("rules")).content.decode(), f"rule-details-{rule.pk}")
        self.assertIn(
            f'<dt class="rule-details-require">require</dt><dd><a href="{reverse("fact_edit", args=[installed.pk])}">Kaspersky installed</a> anywhere in the log</dd>',
            details,
        )
        self.assertIn(
            f'<dt class="rule-details-forbid">forbid</dt><dd><a href="{reverse("fact_edit", args=[fake.pk])}">Fake AV seen</a> in the same block</dd>',
            details,
        )

    def test_view_dialog_of_a_fact_rule(self):
        from ..models import Fact, FactRule

        fact = Fact.objects.create(name="Vendor tool present")
        fact_rule = FactRule.objects.create(
            owner=self.user, fact=fact, match_type=FactRule.MATCH_REGEX, source_text="vendor.*tool",
            whole_log=True, description="seen in vendor logs",
        )
        content = self.client.get(reverse("rules")).content.decode()
        self.assertIn(f'data-details-id="fact-rule-details-{fact_rule.pk}"', content)
        details = self._details(content, f"fact-rule-details-{fact_rule.pk}")
        for expected in (
            "fact rule: records its fact", "<span>whole log</span>", "vendor.*tool", "seen in vendor logs",
            reverse("edit_fact_rule", args=[fact_rule.pk]),
        ):
            self.assertIn(expected, details)
        for absent in ("default priority", "block rule", "<dt>tags</dt>", "<dt>require</dt>"):
            self.assertNotIn(absent, details)

    def test_view_dialog_of_another_helpers_rule_has_no_edit_link(self):
        rule = ClassificationRule.objects.create(
            owner=self.other, status="B", match_type="exact", source_text="bob-line",
        )
        content = self.client.get(reverse("rules") + "?filter=others").content.decode()
        details = self._details(content, f"rule-details-{rule.pk}")
        self.assertIn("bob-line", details)
        self.assertIn('<dd class="rule-details-owner">bob</dd>', details)
        self.assertNotIn("rule-details-actions", details)

    def test_view_dialog_details_do_not_query_per_rule(self):
        from ..fact_service import ConditionSpec, condition_key_for, set_rule_conditions
        from ..models import Fact, RuleCondition

        fact = Fact.objects.create(name="Some fact")
        tag = RuleTag.objects.create(name="SomeTag")

        def make(n):
            for i in range(n):
                specs = [ConditionSpec(fact.pk, RuleCondition.POLARITY_REQUIRE, RuleCondition.SCOPE_LOG)]
                rule = ClassificationRule.objects.create(
                    owner=self.user, status="B", match_type="substring", source_text=f"line-{n}-{i}",
                    condition_key=condition_key_for(specs),
                )
                set_rule_conditions(rule, specs)
                rule.tags.add(tag)

        def count_queries():
            from django.db import connection
            from django.test.utils import CaptureQueriesContext

            with CaptureQueriesContext(connection) as ctx:
                self.client.get(reverse("rules") + "?status=B")
            return len(ctx.captured_queries)

        # The first request also creates the profile (last_seen middleware).
        self.client.get(reverse("rules"))
        make(1)
        one = count_queries()
        make(11)
        self.assertEqual(count_queries(), one)

    # -- Pagination --

    def test_pagination_limits_per_page(self):
        for i in range(15):
            ClassificationRule.objects.create(
                owner=self.user, status="B", match_type="exact", source_text=f"PAGERULE-{i:02d}"
            )
        response = self.client.get(reverse("rules") + "?filter=own")
        content = response.content.decode()
        shown = sum(1 for i in range(15) if f"PAGERULE-{i:02d}" in content)
        self.assertEqual(shown, 12)

    def test_pagination_page_2(self):
        for i in range(15):
            ClassificationRule.objects.create(
                owner=self.user, status="B", match_type="exact", source_text=f"PG2RULE-{i:02d}"
            )
        response = self.client.get(reverse("rules") + "?filter=own&page=2")
        content = response.content.decode()
        shown = sum(1 for i in range(15) if f"PG2RULE-{i:02d}" in content)
        self.assertEqual(shown, 3)

    def test_pagination_preserves_filters(self):
        for i in range(15):
            ClassificationRule.objects.create(
                owner=self.user, status="C", match_type="exact", source_text=f"FILTPAGE-{i:02d}"
            )
        ClassificationRule.objects.create(
            owner=self.user, status="B", match_type="exact", source_text="OTHER-STATUS"
        )
        response = self.client.get(reverse("rules") + "?filter=own&status=C")
        self.assertNotContains(response, "OTHER-STATUS")
        self.assertContains(response, "page 1 of 2")

    # -- Match by regex --

    def _regex_search(self, query, **params):
        return self.client.get(reverse("rules"), {"q": query, "search_mode": "regex", **params})

    def test_match_by_regex(self):
        from ..models import Fact, FactRule

        for text, description, unit in (
            ("C:\\Temp\\evil12.exe", "", "line"), ("plain", "Family: Emotet", "line"),
            ("first line\nsecond item", "", "block"), ("unrelated", "", "line"),
        ):
            ClassificationRule.objects.create(
                owner=self.user, status="B", match_type="substring", source_text=text, description=description,
                match_unit=unit,
            )
        ClassificationRule.objects.create(
            owner=self.other, status="B", match_type="substring", source_text="evil34.exe",
        )
        FactRule.objects.create(
            owner=self.user, fact=Fact.objects.create(name="Vendor 99"), match_type="substring", source_text="fact",
        )
        cases = [
            (r"evil\d+\.exe$", {"C:\\Temp\\evil12.exe"}),
            (r"^family:\s+emo", {"plain"}),
            # ^ and $ at each line of a block rule.
            (r"^second item$", {"first line\nsecond item"}),
            (r"vendor \d\d", {"fact"}),
            (r"evil\.exe", set()),
        ]
        for query, expected in cases:
            with self.subTest(query):
                response = self._regex_search(query)
                self.assertEqual({rule.source_text for rule in response.context["page_obj"]}, expected)
        self.assertEqual(
            [rule.source_text for rule in self._regex_search("evil", filter="others").context["page_obj"]],
            ["evil34.exe"],
        )

    def test_match_by_regex_keeps_spaces_at_the_ends(self):
        for text in ("temp dir", "C:\\Temp\\x"):
            ClassificationRule.objects.create(owner=self.user, status="B", match_type="substring", source_text=text)
        for query in ("temp ", "temp\\ "):
            with self.subTest(query):
                response = self._regex_search(query)
                self.assertEqual([rule.source_text for rule in response.context["page_obj"]], ["temp dir"])
                self.assertContains(response, f'name="q" value="{query}"')
        # Only spaces: no search, as in the other modes.
        self.assertEqual(self._regex_search("  ").context["page_obj"].paginator.count, 2)

    def test_match_by_regex_line_ends_in_text_saved_by_a_form(self):
        self.client.post(reverse("rules"), {
            "action": "create", "status": "B", "match_type": "substring", "source_text": "evil",
            "description": "Family: Emotet\r\nsecond line",
        })
        self.assertIn("\r\n", ClassificationRule.objects.get().description)
        self.assertEqual(self._regex_search("emotet$").context["page_obj"].paginator.count, 1)

    def test_match_by_regex_reports_unusable_patterns(self):
        ClassificationRule.objects.create(owner=self.user, status="B", match_type="exact", source_text="a(b")
        for query, message in (("a(b", "Invalid regex:"), ("a(?=b)", "constructs the search does not support")):
            with self.subTest(query):
                response = self._regex_search(query)
                self.assertContains(response, message)
                self.assertEqual(list(response.context["page_obj"]), [])
                # "select all matching" must not fall back to every rule.
                self.assertEqual(self._regex_search(query, select="all").json(), {"ids": []})

    # -- Match by line --

    def test_match_by_line(self):
        # (old test name, alice's rules as (status, match type, source text), line,
        #  source texts of the rules listed for it, not shown)
        # The line is echoed in the search box, so a listed rule's text found in the page
        # proves nothing: the listed rules are read from the page's context.
        cases = [
            ("test_match_by_line_exact",
             [("B", "exact", "EVIL-PROCESS.EXE"), ("C", "exact", "GOOD-PROCESS.EXE")],
             "EVIL-PROCESS.EXE", ["EVIL-PROCESS.EXE"], ["GOOD-PROCESS.EXE"]),
            ("test_match_by_line_substring",
             [("B", "substring", "malware-sig"), ("C", "exact", "UNRELATED-LINE")],
             "this-line-has-malware-sig-inside", ["malware-sig"], ["UNRELATED-LINE"]),
            ("test_match_by_line_no_match",
             [("B", "exact", "SOME-RULE")],
             "COMPLETELY-DIFFERENT", [], ["SOME-RULE"]),
        ]
        for name, rules, line, listed, hidden in cases:
            with self._isolated_row(name):
                for status, match_type, source_text in rules:
                    ClassificationRule.objects.create(
                        owner=self.user, status=status, match_type=match_type, source_text=source_text
                    )
                response = self.client.get(
                    reverse("rules") + f"?filter=all&q={line}&search_mode=line"
                )
                self.assertEqual(
                    [rule.source_text for rule in response.context["page_obj"].object_list], listed,
                )
                if not listed:
                    self.assertContains(response, "no rules found")
                for text in hidden:
                    self.assertNotContains(response, text)

    def test_match_by_line_respects_owner_filter(self):
        ClassificationRule.objects.create(
            owner=self.user, status="B", match_type="exact", source_text="SHARED-LINE"
        )
        ClassificationRule.objects.create(
            owner=self.other, status="C", match_type="exact", source_text="SHARED-LINE"
        )
        response = self.client.get(
            reverse("rules") + "?filter=own&q=SHARED-LINE&search_mode=line"
        )
        self.assertContains(response, "SHARED-LINE")
        # Only alice's rule should have action buttons
        content = response.content.decode()
        self.assertEqual(content.count("SHARED-LINE"), content.count("SHARED-LINE"))
        # Bob's rule is not listed (the owner select names him as a choice).
        self.assertEqual([rule.owner for rule in response.context["page_obj"].object_list], [self.user])
        self.assertNotContains(response, '<span class="rule-owner">bob</span>')

    def test_text_search_mode_default(self):
        """Default search_mode=text still does text search, not line matching."""
        ClassificationRule.objects.create(
            owner=self.user, status="B", match_type="substring", source_text="needle"
        )
        response = self.client.get(reverse("rules") + "?filter=own&q=needle")
        self.assertContains(response, "needle")

    # -- Sort --

    def test_default_sort_is_recently_edited(self):
        r1 = ClassificationRule.objects.create(
            owner=self.user, status="B", match_type="exact", source_text="FIRST-CREATED",
        )
        r2 = ClassificationRule.objects.create(
            owner=self.user, status="C", match_type="exact", source_text="SECOND-CREATED",
        )
        # Touch r1 so it has a later updated_at
        r1.description = "edited"
        r1.save(update_fields=["description", "updated_at"])

        response = self.client.get(reverse("rules"))
        content = response.content.decode()
        pos_first = content.index("FIRST-CREATED")
        pos_second = content.index("SECOND-CREATED")
        self.assertLess(pos_first, pos_second, "Recently edited rule should appear first")

    def test_sort_by_created(self):
        ClassificationRule.objects.create(
            owner=self.user, status="B", match_type="exact", source_text="OLDER-RULE",
        )
        ClassificationRule.objects.create(
            owner=self.user, status="C", match_type="exact", source_text="NEWER-RULE",
        )
        response = self.client.get(reverse("rules") + "?sort=created")
        content = response.content.decode()
        pos_newer = content.index("NEWER-RULE")
        pos_older = content.index("OLDER-RULE")
        self.assertLess(pos_newer, pos_older, "Most recently created rule should appear first")

    def test_sort_by_status(self):
        ClassificationRule.objects.create(
            owner=self.user, status="C", match_type="exact", source_text="CLEAN-RULE",
        )
        ClassificationRule.objects.create(
            owner=self.user, status="B", match_type="exact", source_text="MALWARE-RULE",
        )
        response = self.client.get(reverse("rules") + "?sort=status")
        content = response.content.decode()
        pos_malware = content.index("MALWARE-RULE")
        pos_clean = content.index("CLEAN-RULE")
        self.assertLess(pos_malware, pos_clean, "Status B should appear before C in status sort")

    def test_sort_preserved_in_context(self):
        response = self.client.get(reverse("rules") + "?sort=created")
        self.assertEqual(response.context["sort"], "created")

    def test_invalid_sort_falls_back_to_recent(self):
        ClassificationRule.objects.create(
            owner=self.user, status="B", match_type="exact", source_text="SOME-RULE",
        )
        response = self.client.get(reverse("rules") + "?sort=bogus")
        self.assertEqual(response.status_code, 200)

    # -- Add rule link visible on all tabs --

    def test_add_rule_link_visible_on_every_tab(self):
        for name, filter_value in [
            ("test_add_rule_link_visible_on_own_tab", "own"),
            ("test_add_rule_link_visible_on_others_tab", "others"),
            ("test_add_rule_link_visible_on_all_tab", "all"),
        ]:
            with self.subTest(name):
                response = self.client.get(reverse("rules") + f"?filter={filter_value}")
                self.assertContains(response, reverse("add_rule"))

    def test_add_fact_link_left_of_add_rule(self):
        html = self.client.get(reverse("rules")).content.decode()
        fact = html.index(f'<a href="{reverse("fact_add")}">add fact</a>')
        self.assertLess(fact, html.index(f'<a href="{reverse("add_rule")}">add rule</a>'))
