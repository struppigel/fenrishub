"""The rules page keeps every filter when changing pages and after acting on
one rule. Follows the links and forms the page really has."""
import re
from html import unescape
from urllib.parse import parse_qs, urlsplit

from django.test import TestCase
from django.urls import reverse

from ..models import Fact, FactRule, RuleTag
from .factories import make_rule, make_superuser, make_user


class RulesFiltersKeptTests(TestCase):
    def setUp(self):
        self.bob = make_user("bob+x")
        make_superuser()
        self.client.login(username="admin", password="password123")
        self.tags = [RuleTag.objects.create(name=name) for name in ("KeptOne", "KeptTwo")]
        self.rules = [make_rule(f"a&b #{i:02d}", owner=self.bob) for i in range(30)]
        for rule in self.rules:
            rule.tags.add(*self.tags)
        self.filters = {
            "filter": ["bob+x"], "status": ["B"], "match": ["exact"], "q": ["a&b #"], "sort": ["created"],
            "tags": [str(tag.pk) for tag in self.tags], "priority": ["19"], "usage": ["unused"],
            "created_from": ["2020-01-01"], "created_to": ["2099-01-01"],
        }

    def get(self, params):
        response = self.client.get(reverse("rules"), params)
        self.assertEqual(response.status_code, 200)
        return response, response.content.decode()

    def form_of(self, html, action, pk):
        """The hidden fields of the row's form for `action` on rule `pk`."""
        for form in re.findall(r"<form method=\"post\".*?</form>", html, re.S):
            fields = {
                name: unescape(value)
                for name, value in re.findall(r'<input type="hidden" name="(\w+)" value="([^"]*)"', form)
            }
            if fields.get("action") == action and fields.get("pk") == str(pk):
                return fields
        self.fail(f"no {action} form for {pk}")

    def assert_kept(self, url, **extra):
        self.assertEqual(parse_qs(urlsplit(url).query), {**self.filters, **extra})

    def test_page_links_keep_every_filter(self):
        response, html = self.get({**self.filters, "page": "2"})
        self.assertEqual(response.context["page_obj"].paginator.count, 30)
        links = [unescape(href) for href in re.findall(r'<a href="(\?page=[^"]*)"', html)]
        self.assertEqual(len(links), 4)  # prev, 1, 3, next
        for link, page in zip(links, "1133"):
            with self.subTest(link):
                self.assert_kept(link, page=[page])
                followed = self.client.get(reverse("rules") + link)
                self.assertEqual(followed.context["page_obj"].paginator.count, 30)

    def test_search_modes_are_kept_by_page_links(self):
        self.filters = {"filter": ["all"], "q": ["a&b #01"], "search_mode": ["line"]}
        for i in range(15):
            make_rule("a&b #01"[:i % 6 + 1], owner=self.bob, match_type="substring", status="BPCGSIJ"[i // 6])
        _, html = self.get(self.filters)
        self.assert_kept(unescape(re.search(r'<a href="(\?page=2[^"]*)"', html)[1]), page=["2"])

    def test_deleting_or_toggling_one_rule_keeps_every_filter_and_the_page(self):
        for action in ("toggle", "delete"):
            with self.subTest(action):
                response, html = self.get({**self.filters, "page": "2"})
                rule = response.context["page_obj"][0]
                response = self.client.post(reverse("rules"), self.form_of(html, action, rule.pk))
                self.assertEqual(response.status_code, 302)
                self.assert_kept(response.url, page=["2"])

    def test_deleting_the_last_rule_of_the_last_page_shows_the_page_before(self):
        for rule in self.rules[25:]:
            rule.delete()
        response, html = self.get({**self.filters, "page": "3"})
        (rule,) = response.context["page_obj"]
        response = self.client.post(reverse("rules"), self.form_of(html, "delete", rule.pk), follow=True)
        self.assertEqual(response.context["page_obj"].number, 2)
        self.assertEqual(response.context["page_obj"].paginator.count, 24)

    def test_acting_on_one_fact_rule_keeps_the_filters(self):
        fact_rule = FactRule.objects.create(
            owner=self.bob, fact=Fact.objects.create(name="Kept"), match_type="exact", source_text="a&b # fact",
        )
        self.filters = {
            "filter": ["bob+x"], "status": ["fact"], "match": ["exact"], "q": ["a&b #"],
            "created_from": ["2020-01-01"], "created_to": ["2099-01-01"],
        }
        for action in ("fact_rule_toggle", "fact_rule_delete"):
            with self.subTest(action):
                _, html = self.get(self.filters)
                response = self.client.post(reverse("facts"), self.form_of(html, action, fact_rule.pk))
                self.assert_kept(response.url)
