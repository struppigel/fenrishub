import json

from django.test import TestCase
from django.urls import reverse

from ..models import ClassificationRule
from .factories import make_rule, make_user


class RulePreviewApiTests(TestCase):
    def setUp(self):
        self.user = make_user()
        self.client.force_login(self.user)
        self.url = reverse("test_rule_api")

    def _post(self, payload):
        return self.client.post(
            self.url,
            json.dumps(payload),
            content_type="application/json",
        )

    # -- Auth & validation --

    def test_auth_and_validation(self):
        # Covers both rule preview endpoints: the line preview (test_rule_api)
        # and the uploaded logs preview (test_rule_logs_api).
        # (old test name, url name, method, payload, logged in, status, response has "error")
        cases = [
            ("test_requires_login", "test_rule_api", "post",
             {"source_text": "x", "match_type": "exact", "lines": ["x"]}, False, 302, False),
            ("logs: test_requires_login", "test_rule_logs_api", "post",
             {"source_text": "x", "match_type": "substring"}, False, 302, False),
            ("test_rejects_get", "test_rule_api", "get", None, True, 405, False),
            ("logs: test_rejects_get", "test_rule_logs_api", "get", None, True, 405, False),
            ("test_rejects_empty_source_text", "test_rule_api", "post",
             {"source_text": "", "match_type": "exact", "lines": ["x"]}, True, 400, True),
            ("logs: test_rejects_empty_source_text", "test_rule_logs_api", "post",
             {"source_text": "", "match_type": "substring"}, True, 400, False),
            ("test_rejects_too_many_lines", "test_rule_api", "post",
             {"source_text": "test", "match_type": "exact", "lines": ["x"] * 501}, True, 400, False),
            ("test_rejects_unsupported_match_type", "test_rule_api", "post",
             {"source_text": "test", "match_type": "invalid", "lines": ["test"]}, True, 400, False),
        ]
        for name, url_name, method, payload, logged_in, status, has_error in cases:
            with self.subTest(name):
                if logged_in:
                    self.client.force_login(self.user)
                else:
                    self.client.logout()
                url = reverse(url_name)
                if method == "get":
                    response = self.client.get(url)
                else:
                    response = self.client.post(url, json.dumps(payload), content_type="application/json")
                self.assertEqual(response.status_code, status)
                if has_error:
                    self.assertIn("error", response.json())

    # -- Exact matching --

    def test_exact_match(self):
        response = self._post({
            "source_text": "EVIL-PROCESS.EXE",
            "match_type": "exact",
            "status": "B",
            "lines": ["EVIL-PROCESS.EXE", "OTHER-LINE", "  EVIL-PROCESS.EXE  "],
        })
        data = response.json()
        self.assertEqual(len(data["results"]), 3)
        self.assertTrue(data["results"][0]["matched"])
        self.assertFalse(data["results"][1]["matched"])
        self.assertTrue(data["results"][2]["matched"])

    # -- Substring matching --

    def test_substring_match(self):
        # Substring is case-sensitive, mirroring the analyzer's `source_text in line`.
        response = self._post({
            "source_text": "evil",
            "match_type": "substring",
            "status": "B",
            "lines": ["this has evil inside", "clean line", "EVIL uppercase"],
        })
        data = response.json()
        self.assertTrue(data["results"][0]["matched"])
        self.assertFalse(data["results"][1]["matched"])
        # Different case must NOT match, exactly as the analyzer would classify it.
        self.assertFalse(data["results"][2]["matched"])

    def test_substring_preview_matches_analyzer_case_sensitivity(self):
        # The preview verdict must equal the analyzer verdict for the same input.
        from ..analyzer import inspect_line_matches, invalidate_rule_buckets_cache

        make_rule(
            "evil",
            owner=self.user,
            status=ClassificationRule.STATUS_MALWARE,
            match_type=ClassificationRule.MATCH_SUBSTRING,
        )
        invalidate_rule_buckets_cache()
        # Analyzer: uppercase line does not match the lowercase substring rule.
        self.assertEqual(inspect_line_matches("EVIL uppercase")["dominant_status"], "?")

        response = self._post({
            "source_text": "evil",
            "match_type": "substring",
            "status": "B",
            "lines": ["EVIL uppercase"],
        })
        # Preview agrees: no match.
        self.assertFalse(response.json()["results"][0]["matched"])

    def test_substring_returns_match_ranges(self):
        response = self._post({
            "source_text": "ab",
            "match_type": "substring",
            "status": "B",
            "lines": ["xabxabx"],
        })
        data = response.json()
        self.assertEqual(data["results"][0]["match_ranges"], [[1, 3], [4, 6]])

    # -- Regex matching --

    def test_regex_match(self):
        response = self._post({
            "source_text": r"evil\d+",
            "match_type": "regex",
            "status": "B",
            "lines": ["evil123 found", "clean line", "evil no digits"],
        })
        data = response.json()
        self.assertTrue(data["results"][0]["matched"])
        self.assertFalse(data["results"][1]["matched"])
        self.assertFalse(data["results"][2]["matched"])

    def test_regex_returns_match_ranges(self):
        response = self._post({
            "source_text": r"\d+",
            "match_type": "regex",
            "status": "B",
            "lines": ["abc123def456"],
        })
        data = response.json()
        self.assertEqual(data["results"][0]["match_ranges"], [[3, 6], [9, 12]])

    def test_regex_invalid_pattern(self):
        response = self._post({
            "source_text": r"[invalid",
            "match_type": "regex",
            "status": "B",
            "lines": ["test"],
        })
        self.assertEqual(response.status_code, 400)
        self.assertIn("error", response.json())

    # -- Parsed matching --

    def test_parsed_returns_parsed_components(self):
        line = r"HKLM\...\Run: [Virtual Pet] => C:\Program Files\ASUS\Virtual Pet\Virtual Pet.exe [33712544 2026-01-17] (ASUSTeK COMPUTER INC. -> ASUSTeK Computer Inc.)"
        response = self._post({
            "source_text": line,
            "match_type": "parsed",
            "status": "B",
            "lines": [line],
        })
        data = response.json()
        result = data["results"][0]
        self.assertTrue(result["matched"])
        self.assertIsNotNone(result["parsed"])
        self.assertEqual(result["parsed"]["entry_type"], "runkey")
        self.assertEqual(result["parsed"]["name"], "Virtual Pet")
        self.assertIn("Virtual Pet.exe", result["parsed"]["filepath"])

    def _parsed_matches(self, source_text, lines):
        response = self._post({
            "source_text": source_text,
            "match_type": "parsed",
            "status": "B",
            "lines": lines,
        })
        self.assertEqual(response.status_code, 200, response.content)
        return [result["matched"] for result in response.json()["results"]]

    def test_parsed_onemonth_file_line_matches_itself(self):
        # Regression: the dry run left `attributes` off the rule's entry, so a
        # One month line (which always carries them) never matched its own rule.
        line = (
            r"2026-04-18 14:32:18 - 2026-04-15 09:00:00 - 0001234 _____ "
            r"(Microsoft Corporation) C:\Windows\System32\foo.exe"
        )
        self.assertEqual(self._parsed_matches(line, [line]), [True])

    def test_parsed_onemonth_directory_line_matches_only_same_attributes(self):
        directory = r"2026-03-18 13:45 - 2026-03-18 13:45 - 000000000 ____D C:\Program Files\Proton\VPN"
        other_dates = r"2026-05-01 08:00 - 2026-05-01 08:00 - 000000000 ____D C:\Program Files\Proton\VPN"
        as_file = r"2026-03-18 13:45 - 2026-03-18 13:45 - 000000000 _____ C:\Program Files\Proton\VPN"
        self.assertEqual(
            self._parsed_matches(directory, [directory, other_dates, as_file]),
            [True, True, False],
        )

    def test_parsed_hidden_installed_program_matches_itself(self):
        line = (
            r"Adobe AIR (HKLM-x32\...\{10E33ABF-D7FB-4F47-900A-7973854AB45A}) "
            r"(Version: 32.0.0.144 - Adobe) Hidden"
        )
        self.assertEqual(self._parsed_matches(line, [line]), [True])

    def test_rule_entry_equals_the_line_entry_it_came_from(self):
        # The analyzer and the preview both build a parsed rule's entry with
        # rule_frst_entry. A rule made from a line must equal that line's own
        # entry; a FrstEntry field missing from RULE_ENTRY_FIELDS breaks this.
        from ..analyzer import parse_rule_line, rule_frst_entry
        from ..frst_extractors import get_frst_entry

        lines = [
            r"HKLM\...\Run: [Virtual Pet] => C:\Program Files\ASUS\Virtual Pet\Virtual Pet.exe [33712544 2026-01-17] (ASUSTeK COMPUTER INC. -> ASUSTeK Computer Inc.)",
            r"2026-03-18 13:45 - 2026-03-18 13:45 - 000000000 ____D C:\Program Files\Proton\VPN",
            r"Adobe AIR (HKLM-x32\...\{10E33ABF-D7FB-4F47-900A-7973854AB45A}) (Version: 32.0.0.144 - Adobe) Hidden",
        ]
        for line in lines:
            with self.subTest(line=line):
                self.assertEqual(rule_frst_entry(parse_rule_line(line, "B")), get_frst_entry(line))

    def test_parsed_non_parseable_line(self):
        response = self._post({
            "source_text": r"HKLM\...\Run: [Virtual Pet] => C:\Program Files\ASUS\Virtual Pet\Virtual Pet.exe [33712544 2026-01-17] (ASUSTeK COMPUTER INC. -> ASUSTeK Computer Inc.)",
            "match_type": "parsed",
            "status": "B",
            "lines": ["just a plain text line"],
        })
        data = response.json()
        self.assertFalse(data["results"][0]["matched"])
        self.assertIsNone(data["results"][0]["parsed"])

    # -- Filepath matching --

    def test_filepath_match(self):
        response = self._post({
            "source_text": "FILEPATH:C:\\Program Files\\test.exe",
            "match_type": "filepath",
            "status": "B",
            "lines": [
                "HKU\\S-1-5-21\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run: [TestApp] => C:\\Program Files\\test.exe [2024-01-01] (Test Corp)",
                "some unrelated line",
            ],
        })
        data = response.json()
        self.assertEqual(len(data["results"]), 2)
        self.assertFalse(data["results"][1]["matched"])

    # -- Response structure --

    def test_response_includes_rule(self):
        response = self._post({
            "source_text": "test-pattern",
            "match_type": "substring",
            "status": "B",
            "lines": ["test-pattern here"],
        })
        data = response.json()
        self.assertIn("rule", data)
        self.assertIn("results", data)
        self.assertIn("status_labels", data)
        self.assertIn("status_precedence", data)

    # -- Existing rule matches --

    def test_results_include_existing_match_fields(self):
        response = self._post({
            "source_text": "test",
            "match_type": "substring",
            "status": "B",
            "lines": ["test line"],
        })
        data = response.json()
        result = data["results"][0]
        self.assertIn("existing_status", result)
        self.assertIn("existing_status_label", result)
        self.assertIn("existing_matches", result)
        self.assertIn("existing_shadowed", result)
        self.assertIn("combined_status", result)
        self.assertIn("combined_status_label", result)

    def test_existing_rule_appears_in_results(self):
        make_rule(
            "known-good",
            owner=self.user,
            status=ClassificationRule.STATUS_CLEAN,
            match_type=ClassificationRule.MATCH_SUBSTRING,
        )
        response = self._post({
            "source_text": "unrelated",
            "match_type": "substring",
            "status": "B",
            "lines": ["this has known-good inside"],
        })
        data = response.json()
        result = data["results"][0]
        self.assertEqual(result["existing_status"], "C")
        self.assertTrue(len(result["existing_matches"]) > 0)
        self.assertEqual(result["existing_matches"][0]["status"], "C")

    # -- Combined status, new rule shadowed and outranked flags --

    def test_combined_status_and_shadowed_outranked_flags(self):
        # Each row: an existing rule (or None), the previewed rule and its one
        # line, and the fields expected on that line's result. True/False/None
        # expectations use assertTrue/assertFalse/assertIsNone.
        S = ClassificationRule
        cases = [
            # When new rule matches and existing rule matches, combined status uses precedence.
            dict(name="test_combined_status_uses_precedence",
                 rule=("shared-text", S.STATUS_CLEAN, S.MATCH_SUBSTRING),
                 post=("shared-text", "substring", "B", "this has shared-text here"),
                 expect={"matched": True, "combined_status": "B"}),
            # When new rule doesn't match but existing does, combined status is from existing.
            dict(name="test_combined_status_without_new_rule_match",
                 rule=("known-good", S.STATUS_CLEAN, S.MATCH_SUBSTRING),
                 post=("no-match", "substring", "B", "this has known-good inside"),
                 expect={"matched": False, "combined_status": "C"}),
            # A new substring rule shadows an existing regex rule (substring > regex):
            # new_rule_shadowed is False when new substring rule shadows existing regex.
            dict(name="test_combined_status_respects_matcher_precedence / "
                      "test_new_rule_not_shadowed_when_higher_tier",
                 rule=(r"evil\d+", S.STATUS_MALWARE, S.MATCH_REGEX),
                 post=("evil", "substring", "C", "evil123 here"),
                 expect={"matched": True, "combined_status": "C",
                         "new_rule_shadowed": False, "new_rule_shadowed_by": None}),
            # A new regex rule is shadowed by an existing substring rule:
            # new_rule_shadowed is True when new regex rule is shadowed by existing substring.
            # new regex rule (priority 3) shadowed by existing substring rule (priority 7)
            dict(name="test_combined_status_new_rule_shadowed_by_higher_matcher / "
                      "test_new_rule_shadowed_flag_set_when_lower_tier",
                 rule=("known", S.STATUS_CLEAN, S.MATCH_SUBSTRING),
                 post=(r"known.*line", "regex", "B", "known-good line"),
                 expect={"matched": True, "combined_status": "C",
                         "new_rule_shadowed": True, "new_rule_shadowed_by": "priority 7",
                         "new_rule_priority": 3, "existing_priority": 7}),
            # new_rule_shadowed is False when both rules are same matcher tier.
            dict(name="test_new_rule_not_shadowed_when_same_tier",
                 rule=("shared", S.STATUS_CLEAN, S.MATCH_SUBSTRING),
                 post=("shared", "substring", "B", "shared text here"),
                 expect={"matched": True, "new_rule_shadowed": False}),
            # new_rule_shadowed is False when no existing rules match.
            dict(name="test_new_rule_not_shadowed_when_no_existing_matches",
                 rule=None,
                 post=("unique-pattern", "substring", "B", "this has unique-pattern inside"),
                 expect={"matched": True, "new_rule_shadowed": False}),
            # new_rule_shadowed when new substring is shadowed by existing exact.
            # new substring rule (priority 7) shadowed by existing exact rule (priority 19)
            dict(name="test_new_rule_shadowed_by_exact_over_substring",
                 rule=("EXACT-MATCH-LINE", S.STATUS_CLEAN, S.MATCH_EXACT),
                 post=("EXACT", "substring", "B", "EXACT-MATCH-LINE"),
                 expect={"matched": True, "new_rule_shadowed": True,
                         "new_rule_shadowed_by": "priority 19",
                         "new_rule_priority": 7, "existing_priority": 19}),
            # new_rule_shadowed and new_rule_outranked fields are present even when
            # new rule doesn't match.
            dict(name="test_shadowed_fields_present_when_not_matched / "
                      "test_outranked_fields_present_when_not_matched",
                 rule=None,
                 post=("no-match", "substring", "B", "something else"),
                 expect={"matched": False,
                         "new_rule_shadowed": False, "new_rule_shadowed_by": None,
                         "new_rule_outranked": False, "new_rule_outranked_by": None}),
            # new_rule_outranked is True when same-tier existing rule has higher status precedence.
            dict(name="test_new_rule_outranked_same_tier",
                 rule=(r"Task.*", S.STATUS_MALWARE, S.MATCH_REGEX),
                 post=(r"Task.*", "regex", "C", "Task: something here"),
                 expect={"matched": True, "new_rule_shadowed": False,
                         "new_rule_outranked": True, "new_rule_outranked_by": "malware",
                         "combined_status": "B"}),
            # new_rule_outranked is False when new rule's status wins.
            dict(name="test_new_rule_not_outranked_when_it_wins",
                 rule=(r"evil\d+", S.STATUS_CLEAN, S.MATCH_REGEX),
                 post=(r"evil\d+", "regex", "B", "evil123 found"),
                 expect={"matched": True, "new_rule_outranked": False, "combined_status": "B"}),
            # new_rule_outranked is False when both have the same status.
            dict(name="test_new_rule_not_outranked_when_same_status",
                 rule=("safe", S.STATUS_CLEAN, S.MATCH_SUBSTRING),
                 post=("safe", "substring", "C", "safe text here"),
                 expect={"matched": True, "new_rule_outranked": False}),
            # new_rule_outranked is False when no existing rules match.
            dict(name="test_new_rule_not_outranked_when_no_existing",
                 rule=None,
                 post=("unique", "substring", "C", "unique text"),
                 expect={"matched": True, "new_rule_outranked": False,
                         "new_rule_outranked_by": None}),
        ]
        from ..analyzer import invalidate_rule_buckets_cache

        for case in cases:
            with self.subTest(case["name"]):
                rule = None
                if case["rule"] is not None:
                    source, status, match_type = case["rule"]
                    rule = make_rule(source, owner=self.user, status=status, match_type=match_type)
                try:
                    source_text, match_type, status, line = case["post"]
                    result = self._post({
                        "source_text": source_text,
                        "match_type": match_type,
                        "status": status,
                        "lines": [line],
                    }).json()["results"][0]
                    for field, expected in case["expect"].items():
                        if expected is True:
                            self.assertTrue(result[field], field)
                        elif expected is False:
                            self.assertFalse(result[field], field)
                        elif expected is None:
                            self.assertIsNone(result[field], field)
                        else:
                            self.assertEqual(result[field], expected, field)
                finally:
                    # The next row must not see this row's existing rule.
                    if rule is not None:
                        rule.delete()
                        invalidate_rule_buckets_cache()

    # -- Multi-pattern aggregation --

    def test_multiple_patterns_aggregate_matches_per_line(self):
        response = self._post({
            "source_text": "alpha\nbeta\ngamma",
            "match_type": "substring",
            "status": "B",
            "lines": ["this has alpha", "this has beta", "this has gamma", "clean line"],
        })
        data = response.json()
        self.assertTrue(data["results"][0]["matched"])
        self.assertTrue(data["results"][1]["matched"])
        self.assertTrue(data["results"][2]["matched"])
        self.assertFalse(data["results"][3]["matched"])

    def test_multiple_patterns_highlight_every_match_on_a_line(self):
        # A line hit by two patterns must show both spans. Keeping only the first
        # matching pattern's ranges made the highlight depend on pattern order.
        response = self._post({
            "source_text": "alpha\nbeta",
            "match_type": "substring",
            "status": "B",
            "lines": ["line with alpha and beta"],
        })
        result = response.json()["results"][0]
        self.assertTrue(result["matched"])
        self.assertEqual(result["match_ranges"], [[10, 15], [20, 24]])

    def test_multiple_patterns_highlight_is_order_independent(self):
        forward = self._post({
            "source_text": "alpha\nbeta",
            "match_type": "substring",
            "status": "B",
            "lines": ["line with alpha and beta"],
        }).json()["results"][0]
        reversed_ = self._post({
            "source_text": "beta\nalpha",
            "match_type": "substring",
            "status": "B",
            "lines": ["line with alpha and beta"],
        }).json()["results"][0]
        self.assertEqual(forward["match_ranges"], reversed_["match_ranges"])

    def test_overlapping_patterns_produce_merged_spans(self):
        response = self._post({
            "source_text": "abcd\nbcde",
            "match_type": "substring",
            "status": "B",
            "lines": ["xxabcdexx"],
        })
        # 'abcd' at 2-6 and 'bcde' at 3-7 union into one span.
        self.assertEqual(response.json()["results"][0]["match_ranges"], [[2, 7]])

    def test_multiple_regex_patterns_highlight_every_match(self):
        response = self._post({
            "source_text": r"a\d+\nb\d+".replace(r"\n", "\n"),
            "match_type": "regex",
            "status": "B",
            "lines": ["a12 and b34"],
        })
        self.assertEqual(response.json()["results"][0]["match_ranges"], [[0, 3], [8, 11]])

    def test_multiple_patterns_rejects_over_limit(self):
        response = self._post({
            "source_text": "\n".join(f"pattern-{i}" for i in range(101)),
            "match_type": "substring",
            "status": "B",
            "lines": ["x"],
        })
        self.assertEqual(response.status_code, 400)

    # -- exclude_rule_id (used by the full-page rule editor) --

    def _existing_rule_payload(self, **overrides):
        payload = {
            "source_text": "known-good",
            "match_type": "substring",
            "status": "B",
            "lines": ["this has known-good inside"],
        }
        payload.update(overrides)
        return payload

    def test_excluded_rule_is_dropped_from_existing_matches(self):
        rule = make_rule(
            "known-good",
            owner=self.user,
            status=ClassificationRule.STATUS_CLEAN,
            match_type=ClassificationRule.MATCH_SUBSTRING,
        )
        result = self._post(
            self._existing_rule_payload(exclude_rule_id=rule.pk)
        ).json()["results"][0]
        # Without the exclusion this rule would report itself as an existing match.
        self.assertEqual(result["existing_matches"], [])
        self.assertEqual(result["existing_status"], "?")
        self.assertIsNone(result["existing_priority"])
        self.assertFalse(result["new_rule_shadowed"])
        self.assertEqual(result["combined_status"], "B")

    def test_without_exclusion_the_rule_still_matches_itself(self):
        make_rule(
            "known-good",
            owner=self.user,
            status=ClassificationRule.STATUS_CLEAN,
            match_type=ClassificationRule.MATCH_SUBSTRING,
        )
        result = self._post(self._existing_rule_payload()).json()["results"][0]
        self.assertEqual(result["existing_status"], "C")
        self.assertTrue(result["existing_matches"])

    def test_excluding_a_higher_priority_rule_unshadows_the_edit(self):
        rule = make_rule(
            "known-good",
            owner=self.user,
            status=ClassificationRule.STATUS_CLEAN,
            match_type=ClassificationRule.MATCH_SUBSTRING,
            priority=20,
        )
        payload = self._existing_rule_payload(priority=5)
        self.assertTrue(self._post(payload).json()["results"][0]["new_rule_shadowed"])

        payload["exclude_rule_id"] = rule.pk
        self.assertFalse(self._post(payload).json()["results"][0]["new_rule_shadowed"])

    def test_another_users_rule_id_is_ignored(self):
        other = make_user("bob")
        rule = make_rule(
            "known-good",
            owner=other,
            status=ClassificationRule.STATUS_CLEAN,
            match_type=ClassificationRule.MATCH_SUBSTRING,
        )
        result = self._post(
            self._existing_rule_payload(exclude_rule_id=rule.pk)
        ).json()["results"][0]
        self.assertEqual(result["existing_status"], "C")

    def test_garbage_exclude_rule_id_is_ignored(self):
        make_rule(
            "known-good",
            owner=self.user,
            status=ClassificationRule.STATUS_CLEAN,
            match_type=ClassificationRule.MATCH_SUBSTRING,
        )
        for value in ("not-a-number", None, "", 999999):
            result = self._post(
                self._existing_rule_payload(exclude_rule_id=value)
            ).json()["results"][0]
            self.assertEqual(result["existing_status"], "C", f"for {value!r}")
