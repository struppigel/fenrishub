"""Rule conditions on tags: a rule applies only where a tag is (or is not)
found, without a fact made for it. A tag is found where a rule carrying it
(or a tag implying it) decided a line, where such a whole-log rule fired, and,
for a built-in tag, where its warning fired."""

import json
from unittest.mock import patch

from django.urls import reverse

from ..analyzer import analyze_log_text
from ..fact_service import (
    ConditionSpec, condition_key_for, conditions_error, conditions_from_payload, set_rule_conditions,
)
from ..models import ClassificationRule, Fact, RuleCondition, RuleTag
from ..rule_sets import resolve_user_rule_set_key
from ..upload_utils import store_cached_analysis
from .factories import make_uploaded_log
from .log_analyzer_api_shared import LogAnalyzerApiBaseTestCase
from .test_llm_api_write import ApiWriteBase

B = ClassificationRule.STATUS_MALWARE
P = ClassificationRule.STATUS_PUP
C = ClassificationRule.STATUS_CLEAN
REQUIRE, FORBID = RuleCondition.POLARITY_REQUIRE, RuleCondition.POLARITY_FORBID
BLOCK, LOG = RuleCondition.SCOPE_BLOCK, RuleCondition.SCOPE_LOG

LOADER = r"HKLM\...\Run: [Ren] => C:\Users\a\AppData\Roaming\ren\loader.exe [1 2026-01-01] () [File not signed]"
TARGET = r"HKLM\...\Run: [Updater] => C:\Users\a\AppData\Roaming\upd.exe [123 2026-01-01] () [File not signed]"
WITH_LOADER = "\n".join([LOADER, "", TARGET])

SPOR_LOG = "\n".join([
    "==================== PERSISTENCE - autostarts ====================",
    "2026-11-20 08:14:02 [task] \\Microsoft\\Windows\\UpdateCheck",
    "    program: C:\\Users\\anna\\AppData\\Roaming\\svc\\run.exe [unsigned]",
    "2026-11-20 08:15:02 [task] \\Microsoft\\Windows\\Defrag",
    "    program: C:\\Windows\\System32\\defrag.exe",
])


def tag_spec(tag, polarity=REQUIRE, scope=LOG):
    return ConditionSpec(None, polarity, scope, tag.pk)


class TagConditionBase(LogAnalyzerApiBaseTestCase):
    def setUp(self):
        super().setUp()
        self.tag = RuleTag.objects.create(name="RenLoader")

    def _rule(self, source_text, status=B, tag=None, **overrides):
        rule = ClassificationRule.objects.create(
            owner=self.user, status=status, match_type=ClassificationRule.MATCH_SUBSTRING,
            source_text=source_text, **overrides,
        )
        if tag is not None:
            rule.tags.add(tag)
        return rule

    def _conditional(self, source_text, status, specs, **overrides):
        rule = self._rule(source_text, status=status, condition_key=condition_key_for(specs), **overrides)
        set_rule_conditions(rule, specs)   # also drops the cached rule buckets
        return rule

    def _line(self, payload, needle):
        return next(line for line in payload["lines"] if needle in line["line"])


class TagConditionAnalysisTests(TagConditionBase):
    def test_require_tag_anywhere_in_the_log(self):
        self._rule("ren\\loader.exe", tag=self.tag)
        rule = self._conditional("upd.exe", B, [tag_spec(self.tag)])

        line = self._line(analyze_log_text(WITH_LOADER), "upd.exe")
        self.assertEqual((line["dominant_status"], line["rule_ids"]), (B, [rule.pk]))
        self.assertTrue(any('requires tag "RenLoader" in the log (L1)' in r for r in line["reasons"]))

        self.assertEqual(self._line(analyze_log_text(TARGET), "upd.exe")["dominant_status"], "?")

    def test_forbid_tag(self):
        self._rule("ren\\loader.exe", tag=self.tag)
        self._conditional("upd.exe", C, [tag_spec(self.tag, FORBID)])
        self.assertEqual(self._line(analyze_log_text(WITH_LOADER), "upd.exe")["dominant_status"], "?")
        line = self._line(analyze_log_text(TARGET), "upd.exe")
        self.assertEqual(line["dominant_status"], C)
        self.assertTrue(any('forbids tag "RenLoader" in the log (not found)' in r for r in line["reasons"]))

    def test_a_tagged_rule_that_does_not_decide_its_line_does_not_count(self):
        # B outranks P on the same line, so the line does not carry the P rule's tag.
        self._rule("ren\\loader.exe", status=P, tag=self.tag)
        self._rule("loader.exe", status=B)
        self._conditional("upd.exe", B, [tag_spec(self.tag)])
        self.assertEqual(self._line(analyze_log_text(WITH_LOADER), "upd.exe")["dominant_status"], "?")

    def test_an_implying_tag_counts(self):
        family = RuleTag.objects.create(name="RenLoader variant")
        family.implied_tags.add(self.tag)
        self._rule("ren\\loader.exe", tag=family)
        self._conditional("upd.exe", B, [tag_spec(self.tag)])
        self.assertEqual(self._line(analyze_log_text(WITH_LOADER), "upd.exe")["dominant_status"], B)

    def test_tags_of_conditional_rules_do_not_count(self):
        other = RuleTag.objects.create(name="other")
        self._conditional("ren\\loader.exe", B, [tag_spec(other, FORBID)]).tags.add(self.tag)
        self._conditional("upd.exe", B, [tag_spec(self.tag)])
        payload = analyze_log_text(WITH_LOADER)
        self.assertEqual(self._line(payload, "loader.exe")["dominant_status"], B)
        self.assertEqual(self._line(payload, "upd.exe")["dominant_status"], "?")

    def test_tag_in_the_same_block(self):
        self._rule("\\AppData\\Roaming\\", status=P, tag=self.tag, all_log_types=True)
        self._conditional("[task]", B, [tag_spec(self.tag, scope=BLOCK)], all_log_types=True)
        payload = analyze_log_text(SPOR_LOG, log_type="Spor")
        self.assertEqual(self._line(payload, "UpdateCheck")["dominant_status"], B)
        self.assertEqual(self._line(payload, "Defrag")["dominant_status"], "?")

    def test_builtin_tag_through_its_warning(self):
        low_memory = RuleTag.objects.get(builtin_code="low_memory")
        self._conditional("upd.exe", B, [tag_spec(low_memory)])
        warning = {"code": "low_memory", "severity": "warning", "title": "t", "message": "m", "details": []}
        with patch("fixlist.analyzer._build_log_warnings", return_value=[warning]):
            line = self._line(analyze_log_text(TARGET), "upd.exe")
        self.assertEqual(line["dominant_status"], B)
        self.assertTrue(any("(the whole log)" in r for r in line["reasons"]))
        self.assertEqual(self._line(analyze_log_text(TARGET), "upd.exe")["dominant_status"], "?")

    def test_tag_and_fact_conditions_together(self):
        fact = Fact.objects.create(name="never found")
        self._rule("ren\\loader.exe", tag=self.tag)
        self._conditional("upd.exe", B, [tag_spec(self.tag), ConditionSpec(fact.pk, FORBID, LOG)])
        self.assertEqual(self._line(analyze_log_text(WITH_LOADER), "upd.exe")["dominant_status"], B)

    def test_adding_the_tag_to_a_rule_later_reaches_the_analysis(self):
        loader_rule = self._rule("ren\\loader.exe")
        self._conditional("upd.exe", B, [tag_spec(self.tag)])
        self.assertEqual(self._line(analyze_log_text(WITH_LOADER), "upd.exe")["dominant_status"], "?")
        from ..tagging import apply_tag

        apply_tag(self.tag, [loader_rule.pk], [])
        self.assertEqual(self._line(analyze_log_text(WITH_LOADER), "upd.exe")["dominant_status"], B)


class TagConditionIdentityTests(TagConditionBase):
    def test_condition_key_tells_a_tag_from_a_fact_with_the_same_id(self):
        self.assertEqual(condition_key_for([ConditionSpec(5, REQUIRE, LOG)]), "r5l")
        self.assertEqual(condition_key_for([ConditionSpec(None, REQUIRE, LOG, 5)]), "rt5l")

    def test_payload_by_id_and_by_name(self):
        specs, error = conditions_from_payload([
            {"tag_id": self.tag.pk, "polarity": "forbid"}, {"tag": "renloader", "scope": "block"},
        ])
        self.assertIsNone(error)
        self.assertEqual(specs, [tag_spec(self.tag, FORBID), tag_spec(self.tag, REQUIRE, BLOCK)])
        self.assertEqual(conditions_error(specs, whole_log=False), "A tag can be in only one condition of a rule.")

    def test_payload_refuses_both_or_neither(self):
        fact = Fact.objects.create(name="f")
        _specs, error = conditions_from_payload([{"tag_id": self.tag.pk, "fact_id": fact.pk}])
        self.assertEqual(error, "Choose a fact or tag for every condition.")
        _specs, error = conditions_from_payload([{"polarity": "require"}])
        self.assertEqual(error, "Choose a fact or tag for every condition.")
        _specs, error = conditions_from_payload([{"tag": "nope"}])
        self.assertEqual(error, "Unknown tag: nope.")

    def test_unknown_tag_id_is_an_error(self):
        self.assertEqual(
            conditions_error([ConditionSpec(None, REQUIRE, LOG, 99999)], whole_log=False),
            "A condition names a tag that no longer exists.",
        )

    def test_tag_delete_is_blocked_while_a_condition_uses_it(self):
        self.client.force_login(self.user)
        rule = self._conditional("upd.exe", B, [tag_spec(self.tag)])
        response = self.client.post(reverse("rule_tags"), {"action": "delete", "pk": self.tag.pk}, follow=True)
        self.assertTrue(RuleTag.objects.filter(pk=self.tag.pk).exists())
        self.assertContains(response, f"(#{rule.pk})")


class TagConditionEditorTests(TagConditionBase):
    def setUp(self):
        super().setUp()
        self.client.force_login(self.user)

    def test_add_page_posts_a_tag_condition(self):
        self.client.post(reverse("add_rule"), {
            "status": B, "match_type": "substring", "source_text": "upd.exe", "priority": "",
            "conditions_present": "1",
            "conditions": json.dumps([{"tag_id": self.tag.pk, "polarity": "require", "scope": "log"}]),
        })
        rule = ClassificationRule.objects.get(source_text="upd.exe")
        self.assertEqual(rule.condition_key, f"rt{self.tag.pk}l")
        self.assertEqual(
            [(c.fact_id, c.tag_id, c.polarity, c.scope) for c in rule.conditions.all()],
            [(None, self.tag.pk, REQUIRE, LOG)],
        )

    def test_edit_page_offers_tags_and_shows_the_condition(self):
        rule = self._conditional("upd.exe", B, [tag_spec(self.tag)])
        response = self.client.get(reverse("edit_rule", args=[rule.pk]))
        data = response.context["conditions_data"]
        self.assertIn({"id": self.tag.pk, "name": "RenLoader"}, data["tags"])
        self.assertEqual(
            data["conditions"], [{"fact_id": None, "tag_id": self.tag.pk, "polarity": REQUIRE, "scope": LOG}],
        )

    def test_rules_page_details_link_the_tag(self):
        rule = self._conditional("upd.exe", B, [tag_spec(self.tag)])
        content = self.client.get(reverse("rules")).content.decode()
        self.assertIn(f'href="{reverse("rule_tag_edit", args=[self.tag.pk])}">RenLoader</a> anywhere in the log', content)
        self.assertIn(f"rule-details-{rule.pk}", content)

    def test_pasted_preview_checks_a_tag_condition(self):
        self._rule("ren\\loader.exe", tag=self.tag)
        response = self.client.post(reverse("test_rule_api"), data=json.dumps({
            "source_text": "upd.exe", "status": B, "match_type": "substring",
            "lines": [LOADER, TARGET], "log_text": WITH_LOADER,
            "conditions": [{"tag_id": self.tag.pk, "polarity": "forbid", "scope": "log"}],
        }), content_type="application/json")
        self.assertEqual(response.status_code, 200, response.content)
        target = response.json()["results"][1]
        self.assertFalse(target["matched"])
        self.assertEqual(target["condition_note"], 'not applied: forbids tag "RenLoader" in the log (L1)')

    def test_preview_of_an_edited_rule_does_not_find_its_own_tags(self):
        # Saved with the condition, the rule becomes conditional and finds no tags itself.
        rule = self._rule("loader.exe", tag=self.tag)
        response = self.client.post(reverse("test_rule_api"), data=json.dumps({
            "source_text": "loader.exe", "status": B, "match_type": "substring",
            "lines": [LOADER], "log_text": LOADER, "exclude_rule_id": rule.pk,
            "conditions": [{"tag_id": self.tag.pk, "polarity": "forbid", "scope": "log"}],
        }), content_type="application/json")
        self.assertEqual(response.status_code, 200, response.content)
        [result] = response.json()["results"]
        self.assertTrue(result["matched"])
        self.assertTrue(result["condition_note"].startswith("conditions hold:"))

    def _stored(self, upload_id, content):
        log = make_uploaded_log(upload_id, content=content, log_type="FRST&Addition")
        key = resolve_user_rule_set_key(self.user)
        store_cached_analysis(log, key, analyze_log_text(content, key, log.log_type))
        return log

    def _scan(self, scope):
        response = self.client.post(reverse("test_rule_logs_api"), data=json.dumps({
            "source_text": "upd.exe", "status": B, "match_type": "substring",
            "conditions": [{"tag_id": self.tag.pk, "polarity": "require", "scope": scope}],
        }), content_type="application/json")
        self.assertEqual(response.status_code, 200, response.content)
        return response.json()

    def test_stored_logs_scan_checks_a_tag_condition(self):
        self._rule("ren\\loader.exe", tag=self.tag)
        self._stored("with-loader", WITH_LOADER)
        self._stored("without-loader", TARGET)
        for scope in (LOG, BLOCK):
            data = self._scan(scope)
            if scope == LOG:
                [result] = data["results"]
                self.assertEqual([ref["upload_id"] for ref in result["logs"]], ["with-loader"])
            else:
                # The loader line is a block of its own: the target's block lacks the tag.
                self.assertEqual(data["results"], [])
            self.assertEqual(data["conditions_unchecked_logs"], 0)


class TagConditionApiTests(ApiWriteBase):
    def test_create_and_read_a_tag_condition(self):
        tag = RuleTag.objects.create(name="RenLoader")
        response = self.post('api_v1_rule_create', body={
            'status': B, 'match_type': 'substring', 'source_text': 'upd.exe',
            'conditions': [{'tag': 'renloader', 'polarity': 'require'}],
        })
        self.assertEqual(response.status_code, 201, response.content)
        [created] = response.json()['created']
        self.assertEqual(created['conditions'], [{'tag_id': tag.pk, 'tag': 'RenLoader', 'polarity': 'require', 'scope': 'log'}])
        detail = self.get('api_v1_rule', created['rule_id']).json()
        self.assertEqual(detail['conditions'], created['conditions'])

    def test_match_rules_names_a_tag_condition_as_a_tag(self):
        tag = RuleTag.objects.create(name="RenLoader")
        specs = [tag_spec(tag)]
        rule = ClassificationRule.objects.create(
            owner=self.admin, status=B, match_type='substring', source_text='upd.exe',
            condition_key=condition_key_for(specs),
        )
        set_rule_conditions(rule, specs)
        body = self.post('api_v1_rule_match', body={'lines': [TARGET]}, raw=self.helper_raw).json()
        [conditional] = body['results'][0]['conditional']
        self.assertEqual(conditional['conditions'], [{'tag': 'RenLoader', 'polarity': 'require', 'scope': 'log'}])

    def test_unknown_tag_is_refused(self):
        response = self.post('api_v1_rule_create', body={
            'status': B, 'match_type': 'substring', 'source_text': 'upd.exe', 'conditions': [{'tag': 'nope'}],
        })
        self.assertEqual(response.status_code, 400)
        self.assertIn('Unknown tag', response.json()['error'])
