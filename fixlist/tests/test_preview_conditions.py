"""The rule editor's previews check a candidate rule's conditions: the pasted
text as one small log, stored logs from the facts of their cached analysis or,
where that is out of date, from their content."""

import json
import time
from unittest.mock import patch

from django.core.cache import cache
from django.urls import reverse

from ..analyzer import (
    _load_fact_buckets, _load_rule_buckets, analyze_log_text, condition_report, conditions_for_specs, find_facts,
    invalidate_rule_buckets_cache,
)
from ..fact_service import ConditionSpec
from ..models import ClassificationRule, Fact, FactRule, FactTagSource, RuleCondition, RuleTag
from ..rule_sets import resolve_user_rule_set_key
from ..rule_test_service import CachedFactCheck, find_line_facts
from ..upload_utils import store_cached_analysis
from .factories import make_uploaded_log
from .log_analyzer_api_shared import LogAnalyzerApiBaseTestCase

B = ClassificationRule.STATUS_MALWARE
REQUIRE, FORBID = RuleCondition.POLARITY_REQUIRE, RuleCondition.POLARITY_FORBID

NVIDIA = r"R2 nvlddmkm; C:\Windows\System32\DriverStore\nvlddmkm.sys [1 2026-01-01] (NVIDIA Corporation)"
TARGET = r"HKLM\...\Run: [Updater] => C:\Users\a\AppData\Roaming\upd.exe [123 2026-01-01] () [File not signed]"
PASTED = "\n".join([NVIDIA, "", TARGET])

SPOR = "\n".join([
    "==================== PERSISTENCE - autostarts ====================",
    "2026-11-20 08:14:02 [task] \\Microsoft\\Windows\\UpdateCheck",
    "    program: C:\\Users\\anna\\AppData\\Roaming\\svc\\run.exe [unsigned]",
    "2026-11-20 08:15:02 [task] \\Microsoft\\Windows\\Defrag",
    "    program: C:\\Windows\\System32\\defrag.exe",
])


class PreviewConditionTests(LogAnalyzerApiBaseTestCase):
    def setUp(self):
        super().setUp()
        # Facts the stored-log preview found from content are kept in the
        # cache; ids and rules_version repeat between rolled-back tests.
        cache.clear()
        self.client.force_login(self.user)
        self.fact = Fact.objects.create(name="nvidia installed")
        self.fact_rule = FactRule.objects.create(
            owner=self.user, fact=self.fact, match_type="substring", source_text="NVIDIA Corporation",
        )

    def _conditions(self, polarity, scope=RuleCondition.SCOPE_LOG, fact=None):
        return [{"fact_id": (fact or self.fact).pk, "polarity": polarity, "scope": scope}]

    def _preview(self, text, conditions, source_text="upd.exe", **extra):
        lines = [line for line in text.split("\n") if line.strip()]
        response = self.client.post(reverse("test_rule_api"), data=json.dumps({
            "source_text": source_text, "status": B, "match_type": "substring",
            "lines": lines, "log_text": text, "conditions": conditions, **extra,
        }), content_type="application/json")
        self.assertEqual(response.status_code, 200, response.content)
        return response.json()["results"]

    # -- the shared pieces --

    def test_find_facts_finds_what_the_analysis_finds(self):
        tag = RuleTag.objects.create(name="NVIDIA")
        ClassificationRule.objects.create(
            owner=self.user, status="S", match_type="substring", source_text="nvlddmkm",
        ).tags.add(tag)
        FactTagSource.objects.create(fact=Fact.objects.create(name="nvidia driver"), tag=tag)
        invalidate_rule_buckets_cache()
        facts, _walked = find_facts(PASTED, _load_rule_buckets("shared"))
        expected = analyze_log_text(PASTED)["facts"]
        self.assertEqual(
            sorted((fid, facts.lines_of(fid)) for fid in facts.fact_ids()),
            sorted((item["id"], item["line_indexes"]) for item in expected),
        )

    def test_condition_report_explains_hold_and_fail(self):
        facts, walked = find_facts(PASTED, _load_rule_buckets("shared"))
        line_nos = [item.line_no for item in walked]
        forbid = conditions_for_specs([ConditionSpec(self.fact.pk, FORBID, RuleCondition.SCOPE_LOG)])
        require = conditions_for_specs([ConditionSpec(self.fact.pk, REQUIRE, RuleCondition.SCOPE_LOG)])
        self.assertEqual(
            condition_report(forbid, facts, 1, None, line_nos),
            (False, 'forbids "nvidia installed" in the log (L1)'),
        )
        self.assertEqual(
            condition_report(require, facts, 1, None, line_nos),
            (True, 'requires "nvidia installed" in the log (L1)'),
        )

    # -- pasted lines --

    def test_forbid_fails_on_pasted_text_with_the_fact(self):
        nvidia, target = self._preview(PASTED, self._conditions(FORBID))
        self.assertFalse(target["matched"])
        self.assertEqual(target["condition_note"], 'not applied: forbids "nvidia installed" in the log (L1)')
        self.assertNotIn("condition_note", nvidia)

    def test_forbid_holds_without_the_fact(self):
        [target] = self._preview(TARGET, self._conditions(FORBID))
        self.assertTrue(target["matched"])
        self.assertTrue(target["condition_note"].startswith("conditions hold:"))

    def test_require_holds(self):
        _nvidia, target = self._preview(PASTED, self._conditions(REQUIRE))
        self.assertTrue(target["matched"])
        self.assertEqual(target["condition_note"], 'conditions hold: requires "nvidia installed" in the log (L1)')

    def test_block_scope_on_pasted_spor_text(self):
        roaming = Fact.objects.create(name="runs from Roaming")
        FactRule.objects.create(
            owner=self.user, fact=roaming, match_type="substring", source_text="\\AppData\\Roaming\\",
            all_log_types=True,
        )
        results = self._preview(
            SPOR, self._conditions(REQUIRE, RuleCondition.SCOPE_BLOCK, roaming), source_text="[task]",
            log_types=["Spor"],
        )
        matched = [result["line"] for result in results if result["matched"]]
        self.assertEqual(len(matched), 1)
        self.assertIn("UpdateCheck", matched[0])

    def test_lines_not_matching_the_text_are_not_checked(self):
        lines = [TARGET]
        response = self.client.post(reverse("test_rule_api"), data=json.dumps({
            "source_text": "upd.exe", "status": B, "match_type": "substring",
            "lines": lines, "log_text": PASTED, "conditions": self._conditions(FORBID),
        }), content_type="application/json")
        [target] = response.json()["results"]
        self.assertTrue(target["matched"])
        self.assertEqual(target["condition_note"], "conditions not checked")

    def test_unknown_fact_is_refused(self):
        response = self.client.post(reverse("test_rule_api"), data=json.dumps({
            "source_text": "upd.exe", "status": B, "match_type": "substring", "lines": [TARGET],
            "conditions": [{"fact_id": 99999, "polarity": "require", "scope": "log"}],
        }), content_type="application/json")
        self.assertEqual(response.status_code, 400)

    # -- stored logs --

    def _stored(self, upload_id, content, analyze=True):
        log = make_uploaded_log(upload_id, content=content, log_type="FRST&Addition")
        if analyze:
            key = resolve_user_rule_set_key(self.user)
            store_cached_analysis(log, key, analyze_log_text(content, key, log.log_type))
        return log

    def _scan(self, conditions):
        response = self.client.post(reverse("test_rule_logs_api"), data=json.dumps({
            "source_text": "upd.exe", "status": B, "match_type": "substring", "conditions": conditions,
        }), content_type="application/json")
        self.assertEqual(response.status_code, 200, response.content)
        return response.json()

    def test_stored_log_with_the_fact_is_left_out(self):
        self._stored("with-nvidia", PASTED)
        self._stored("without-nvidia", TARGET)
        data = self._scan(self._conditions(FORBID))
        [result] = data["results"]
        self.assertEqual([ref["upload_id"] for ref in result["logs"]], ["without-nvidia"])
        self.assertEqual(data["conditions_unchecked_logs"], 0)

    def test_logs_analyzed_before_the_fact_changed_are_checked_from_their_content(self):
        self._stored("with-nvidia", PASTED)
        self._stored("without-nvidia", TARGET)
        self.fact_rule.description = "changed after the analysis"
        self.fact_rule.save()
        data = self._scan(self._conditions(FORBID))
        [result] = data["results"]
        self.assertEqual(result["logs"], [{"upload_id": "without-nvidia", "line_number": 1}])
        self.assertEqual(data["conditions_unchecked_logs"], 0)

    def test_logs_without_an_analysis_are_checked_from_their_content(self):
        self._stored("never-analyzed", PASTED, analyze=False)
        self.assertEqual(self._scan(self._conditions(FORBID))["results"], [])
        data = self._scan(self._conditions(REQUIRE))
        [result] = data["results"]
        self.assertEqual(result["logs"], [{"upload_id": "never-analyzed", "line_number": 3}])
        self.assertEqual(data["conditions_unchecked_logs"], 0)

    def test_a_fact_rule_changed_after_the_analysis_is_used(self):
        # The cached analysis found no fact; the fact rule now finds it.
        self._stored("with-nvidia", PASTED)
        self.fact_rule.source_text = "Roaming"
        self.fact_rule.save()
        invalidate_rule_buckets_cache()
        data = self._scan(self._conditions(REQUIRE, RuleCondition.SCOPE_BLOCK))
        [result] = data["results"]
        self.assertEqual([ref["upload_id"] for ref in result["logs"]], ["with-nvidia"])

    def test_block_scope_looks_at_the_block_only(self):
        roaming = Fact.objects.create(name="runs from Roaming")
        FactRule.objects.create(
            owner=self.user, fact=roaming, match_type="substring", source_text="\\AppData\\Roaming\\",
            all_log_types=True,
        )
        make_uploaded_log("spor-log", content=SPOR, log_type="Spor")
        response = self.client.post(reverse("test_rule_logs_api"), data=json.dumps({
            "source_text": "[task]", "status": B, "match_type": "substring", "log_types": ["Spor"],
            "conditions": self._conditions(REQUIRE, RuleCondition.SCOPE_BLOCK, roaming),
        }), content_type="application/json")
        data = response.json()
        self.assertEqual([result["line"] for result in data["results"]], [SPOR.split("\n")[1]])
        self.assertEqual(data["conditions_unchecked_logs"], 0)

    def test_section_scope_forbid(self):
        content = "\n".join([
            "==================== Services (Whitelisted) ====================",
            NVIDIA,
            "==================== Registry (Whitelisted) ====================",
            TARGET,
        ])
        self._stored("two-sections", content, analyze=False)
        data = self._scan(self._conditions(FORBID, RuleCondition.SCOPE_SECTION))
        [result] = data["results"]
        self.assertEqual(result["logs"], [{"upload_id": "two-sections", "line_number": 4}])

    def test_whole_log_rule_on_a_log_without_an_analysis(self):
        self._stored("with-nvidia", PASTED, analyze=False)
        self._stored("without-nvidia", TARGET, analyze=False)
        response = self.client.post(reverse("test_rule_logs_api"), data=json.dumps({
            "source_text": "upd\\.exe", "status": B, "match_type": "regex", "whole_log": True,
            "conditions": self._conditions(REQUIRE),
        }), content_type="application/json")
        data = response.json()
        self.assertEqual([log["upload_id"] for log in data["logs"]], ["with-nvidia"])
        self.assertEqual(data["conditions_unchecked_logs"], 0)

    def test_facts_found_from_content_are_kept_for_the_next_request(self):
        self._stored("never-analyzed", PASTED, analyze=False)
        first = self._scan(self._conditions(FORBID))
        with patch("fixlist.rule_test_service.find_line_facts") as find:
            second = self._scan(self._conditions(FORBID))
        find.assert_not_called()
        self.assertEqual(first, second)

    def test_a_tag_put_on_a_rule_after_a_preview_counts_in_the_next(self):
        tag = RuleTag.objects.create(name="NVIDIA")
        rule = ClassificationRule.objects.create(
            owner=self.user, status="S", match_type="substring", source_text="nvlddmkm",
        )
        invalidate_rule_buckets_cache()
        self._stored("never-analyzed", PASTED, analyze=False)
        conditions = [{"tag_id": tag.pk, "polarity": FORBID, "scope": RuleCondition.SCOPE_LOG}]
        self.assertEqual(len(self._scan(conditions)["results"]), 1)
        # No saved condition or tag source names the tag: no new rules_version.
        rule.tags.add(tag)
        self.assertEqual(self._scan(conditions)["results"], [])

    def _rescan_finds_anew(self, conditions):
        """Whether a second scan finds facts in the content again (the first
        one's were not kept for it)."""
        with patch("fixlist.rule_test_service.find_line_facts", wraps=find_line_facts) as find:
            data = self._scan(conditions)
        return find.called, data

    def test_facts_of_fact_rules_survive_other_rule_changes(self):
        self._stored("never-analyzed", PASTED, analyze=False)
        self._scan(self._conditions(FORBID, RuleCondition.SCOPE_BLOCK))
        ClassificationRule.objects.create(owner=self.user, status="C", match_type="substring", source_text="x")
        invalidate_rule_buckets_cache()  # as saving a rule does: a new rules_version
        found_anew, _data = self._rescan_finds_anew(self._conditions(FORBID, RuleCondition.SCOPE_BLOCK))
        self.assertFalse(found_anew)

    def test_a_deleted_fact_rule_is_noticed(self):
        self._stored("never-analyzed", PASTED, analyze=False)
        self.assertEqual(self._scan(self._conditions(FORBID))["results"], [])
        self.fact_rule.delete()
        invalidate_rule_buckets_cache()
        # Kept facts would still forbid the line.
        self.assertEqual(len(self._scan(self._conditions(FORBID))["results"]), 1)

    def test_facts_with_tag_sources_follow_every_rule_change(self):
        FactTagSource.objects.create(fact=self.fact, tag=RuleTag.objects.create(name="NVIDIA"))
        self._stored("never-analyzed", PASTED, analyze=False)
        self._scan(self._conditions(FORBID))
        ClassificationRule.objects.create(owner=self.user, status="C", match_type="substring", source_text="x")
        invalidate_rule_buckets_cache()
        found_anew, _data = self._rescan_finds_anew(self._conditions(FORBID))
        self.assertTrue(found_anew)

    def test_tag_conditions_follow_every_rule_change(self):
        tag = RuleTag.objects.create(name="NVIDIA")
        conditions = [{"tag_id": tag.pk, "polarity": FORBID, "scope": RuleCondition.SCOPE_LOG}]
        self._stored("never-analyzed", PASTED, analyze=False)
        self._scan(conditions)
        ClassificationRule.objects.create(owner=self.user, status="C", match_type="substring", source_text="x")
        invalidate_rule_buckets_cache()
        found_anew, _data = self._rescan_finds_anew(conditions)
        self.assertTrue(found_anew)

    def test_logs_past_the_time_budget_are_unchecked(self):
        log = self._stored("never-analyzed", PASTED, analyze=False)
        # A deadline long past: no time to read the log's facts.
        check = CachedFactCheck([ConditionSpec(self.fact.pk, FORBID, RuleCondition.SCOPE_LOG)], "shared", deadline=0.0,
                                read_content=True)
        check.prepare(log.pk, log.upload_id, log.content, log.content_hash, log.log_type)
        self.assertEqual(check("never-analyzed", 1), "unchecked")
        check.save()  # nothing found, nothing kept

    def test_loading_the_rules_does_not_use_up_the_time_budget(self):
        # After a restart or a saved rule the rules are compiled anew: before the clock starts.
        self._stored("never-analyzed", PASTED, analyze=False)
        invalidate_rule_buckets_cache()
        load = _load_fact_buckets

        def slow_load(*args, **kwargs):
            time.sleep(0.3)
            return load(*args, **kwargs)

        with patch("fixlist.analyzer._load_fact_buckets", slow_load), \
                patch("fixlist.views.rules.LOG_PREVIEW_TIME_BUDGET_S", 0.2):
            data = self._scan(self._conditions(REQUIRE))
        self.assertEqual(data["conditions_unchecked_logs"], 0)
        self.assertEqual([[ref["upload_id"] for ref in result["logs"]] for result in data["results"]],
                         [["never-analyzed"]])

    def test_facts_of_fact_rules_alone_are_found_without_the_classification_rules(self):
        # Compiling every classification rule takes seconds; fact rules alone a moment.
        log = self._stored("never-analyzed", PASTED, analyze=False)
        invalidate_rule_buckets_cache()
        check = CachedFactCheck([ConditionSpec(self.fact.pk, REQUIRE, RuleCondition.SCOPE_LOG)], "shared",
                                read_content=True)
        with patch("fixlist.analyzer._load_rule_buckets") as full_load:
            check.warm([log.log_type])
            check.prepare(log.pk, log.upload_id, log.content, log.content_hash, log.log_type)
            self.assertEqual(check("never-analyzed", 2), "hold")
        full_load.assert_not_called()

    def test_facts_with_tag_sources_still_read_the_classification_rules(self):
        FactTagSource.objects.create(fact=self.fact, tag=RuleTag.objects.create(name="NVIDIA"))
        check = CachedFactCheck([ConditionSpec(self.fact.pk, REQUIRE, RuleCondition.SCOPE_LOG)], "shared",
                                read_content=True)
        invalidate_rule_buckets_cache()
        with patch("fixlist.analyzer._load_rule_buckets", wraps=_load_rule_buckets) as full_load:
            check.warm(["FRST&Addition"])
        full_load.assert_called_once()

    def test_unchecked_lines_are_left_out(self):
        # Possibly wrong hits: only lines whose conditions were checked and hold are listed.
        self._stored("checked", TARGET, analyze=False)
        self._stored("unchecked", TARGET + "\n" + TARGET.replace("upd.exe", "upd.exe "), analyze=False)

        def check(_self, upload_id, _index):
            return "unchecked" if upload_id == "unchecked" else "hold"

        with patch.object(CachedFactCheck, "__call__", check):
            data = self._scan(self._conditions(REQUIRE))
        self.assertEqual([[ref["upload_id"] for ref in result["logs"]] for result in data["results"]], [["checked"]])
        self.assertEqual((data["logs_matched"], data["line_hits"], data["distinct_lines"]), (1, 1, 1))
        self.assertEqual(data["conditions_unchecked_logs"], 1)

    def test_unchecked_logs_are_left_out_of_whole_log_results(self):
        self._stored("checked", TARGET, analyze=False)
        self._stored("unchecked", TARGET, analyze=False)

        def check(_self, upload_id, _index):
            return "unchecked" if upload_id == "unchecked" else "hold"

        with patch.object(CachedFactCheck, "__call__", check):
            response = self.client.post(reverse("test_rule_logs_api"), data=json.dumps({
                "source_text": "upd\\.exe", "status": B, "match_type": "regex", "whole_log": True,
                "conditions": self._conditions(REQUIRE),
            }), content_type="application/json")
        data = response.json()
        self.assertEqual([log["upload_id"] for log in data["logs"]], ["checked"])
        self.assertEqual((data["logs_matched"], data["conditions_unchecked_logs"]), (1, 1))

    def test_without_conditions_the_scan_is_unchanged(self):
        self._stored("with-nvidia", PASTED, analyze=False)
        data = self._scan([])
        [result] = data["results"]
        self.assertEqual(result["logs"], [{"upload_id": "with-nvidia", "line_number": 3}])
