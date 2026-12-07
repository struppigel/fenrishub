from django.test import SimpleTestCase, TestCase

from ..analyzer import analyze_log_text, invalidate_rule_buckets_cache
from ..frst_extractors import browser_extension_snippet


class BrowserExtensionSnippetTests(SimpleTestCase):
    """`browser_extension_snippet` turns a `<BROWSER> Extension:` line into a
    `Comment:` naming the extension plus the folder FRST should delete."""

    # (old test name, line, expected snippet)
    SNIPPET_CASES = [
        (
            'chrome_extension',
            r"CHR Extension: (Google Docs Offline) - "
            r"C:\Users\Administrator\AppData\Local\Google\Chrome\User Data\Default"
            r"\Extensions\ghbmnnjooekpmoecnnnilnnbdlolhkhi [2026-04-01]",
            "Comment: Browser extension - Google Docs Offline\n"
            r"C:\Users\Administrator\AppData\Local\Google\Chrome\User Data\Default"
            r"\Extensions\ghbmnnjooekpmoecnnnilnnbdlolhkhi",
        ),
        (
            'vivaldi_extension',
            r"VIV Extension: (McAfee® WebAdvisor) - "
            r"C:\Users\Sammy\AppData\Local\Vivaldi\User Data\Default"
            r"\Extensions\fheoggkfdfchfphceeifdbepaooicaho [2022-04-17]",
            "Comment: Browser extension - McAfee® WebAdvisor\n"
            r"C:\Users\Sammy\AppData\Local\Vivaldi\User Data\Default"
            r"\Extensions\fheoggkfdfchfphceeifdbepaooicaho",
        ),
    ] + [
        (
            f'edge_brave_firefox_and_vivaldi_prefixes:{prefix}',
            rf"{prefix} Extension: (Some Ext) - C:\ext\abcd [2026-05-30]",
            "Comment: Browser extension - Some Ext\n" + r"C:\ext\abcd",
        )
        for prefix in ("Edge", "BRA", "FF", "VIV")
    ] + [
        (
            'name_with_nested_parentheses',
            r"BRA Extension: (Brave Ad Block Updater (Brave First Party Adblock "
            r"Filters (plaintext))) - C:\Users\Administrator\AppData\Local"
            r"\BraveSoftware\Brave-Browser\User Data\adcocjohghhfpidemphmcmlmhnfgikei "
            r"[2026-05-08]",
            "Comment: Browser extension - Brave Ad Block Updater "
            "(Brave First Party Adblock Filters (plaintext))\n"
            r"C:\Users\Administrator\AppData\Local\BraveSoftware\Brave-Browser"
            r"\User Data\adcocjohghhfpidemphmcmlmhnfgikei",
        ),
        (
            'missing_date_bracket',
            r"CHR Extension: (Some Ext) - C:\ext\abcd",
            "Comment: Browser extension - Some Ext\n" + r"C:\ext\abcd",
        ),
        (
            'attention_marker_is_stripped',
            r"CHR Extension: (Bad Ext) - C:\ext\abcd [2026-05-30] <==== ATTENTION",
            "Comment: Browser extension - Bad Ext\n" + r"C:\ext\abcd",
        ),
        (
            'attention_marker_without_date',
            r"CHR Extension: (Bad Ext) - C:\ext\abcd <==== ATTENTION",
            "Comment: Browser extension - Bad Ext\n" + r"C:\ext\abcd",
        ),
        (
            # FRST appends tags such as [UpdateUrl:0] after the date; every trailing
            # bracket group has to come off, not just the last one.
            'multiple_trailing_bracket_tags_are_stripped',
            r"CHR Extension: (Save to Google Drive) - "
            r"C:\Users\angel7\AppData\Local\HQgflmYAuy [2024-10-30] "
            r"[UpdateUrl:0] <==== ATTENTION",
            "Comment: Browser extension - Save to Google Drive\n"
            r"C:\Users\angel7\AppData\Local\HQgflmYAuy",
        ),
    ]

    def test_snippet(self):
        for name, line, expected in self.SNIPPET_CASES:
            with self.subTest(name):
                self.assertEqual(browser_extension_snippet(line), expected)

    def test_real_username_is_preserved(self):
        # The path must be literal — never normalized to "username" — so the
        # fixlist deletes the folder on the actual machine.
        line = (
            r"CHR Extension: (Some Ext) - C:\Users\Oskar\AppData\Local\Google"
            r"\Chrome\User Data\Default\Extensions\abcd [2026-05-30]"
        )
        snippet = browser_extension_snippet(line)
        self.assertIn(r"C:\Users\Oskar\AppData", snippet)
        self.assertNotIn("username", snippet)

    # (old test name, line)
    NONE_CASES = [
        (
            'vivaldi_profile_line_is_not_an_extension',
            r"VIV Profile: C:\Users\Sammy\AppData\Local\Vivaldi\User Data\Default [2022-04-17]",
        ),
        ('no_file_marker_returns_none', r"CHR Extension: (Some Ext) - (No File)"),
        # These carry an extension ID, not a path — FRST removes them as written.
        (
            'registry_forced_extension_line_returns_none',
            r"CHR HKLM\...\Chrome\Extension: [ihcjicgdanjaechkgeegckofjjedodee]",
        ),
        (
            'registry_forced_extension_line_returns_none',
            r"Edge HKLM-x32\...\Edge\Extension: [bojobppfploabceghnmlahpoonbcbacn]",
        ),
        (
            'other_browser_lines_return_none',
            r"CHR Profile: C:\Users\Administrator\AppData\Local\Google\Chrome"
            r"\User Data\Default [2026-05-30]",
        ),
        (
            'other_browser_lines_return_none',
            r"FF Plugin: @java.com/DTPlugin,version=11.471.0 -> "
            r"A:\java\bin\dtplugin\npDeployJava1.dll [2025-09-25] "
            r"(Oracle America, Inc. -> Oracle Corporation)",
        ),
        ('other_browser_lines_return_none', ""),
        ('other_browser_lines_return_none', None),
    ]

    def test_returns_none(self):
        for name, line in self.NONE_CASES:
            with self.subTest(name, line=line):
                self.assertIsNone(browser_extension_snippet(line))


class BrowserExtensionAnalyzerFlagTests(TestCase):
    """`analyze_log_text` attaches the snippet as `fixlist_replacement` so the
    frontend inserts it into the Fixlist instead of the raw line."""

    def setUp(self):
        invalidate_rule_buckets_cache()

    def _line_result(self, line):
        result = analyze_log_text(line)
        self.assertEqual(len(result["lines"]), 1)
        return result["lines"][0]

    def test_extension_line_sets_fixlist_replacement(self):
        line = (
            r"CHR Extension: (Google Docs Offline) - C:\Users\Administrator"
            r"\AppData\Local\Google\Chrome\User Data\Default\Extensions"
            r"\ghbmnnjooekpmoecnnnilnnbdlolhkhi [2026-04-01]"
        )
        result = self._line_result(line)
        self.assertEqual(
            result["fixlist_replacement"],
            "Comment: Browser extension - Google Docs Offline\n"
            r"C:\Users\Administrator\AppData\Local\Google\Chrome\User Data\Default"
            r"\Extensions\ghbmnnjooekpmoecnnnilnnbdlolhkhi",
        )

    def test_defender_exclusion_still_wins_its_own_line(self):
        line = (
            r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths"
            r"|C:\Users\Oskar\AppData\Local\Temp"
        )
        result = self._line_result(line)
        self.assertTrue(
            result["fixlist_replacement"].startswith("PowerShell: Remove-MpPreference")
        )
