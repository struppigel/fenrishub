from django.test import SimpleTestCase, TestCase

from ..analyzer import analyze_log_text, invalidate_rule_buckets_cache
from ..frst_extractors import defender_exclusion_path, defender_exclusion_snippet


class DefenderExclusionSnippetTests(SimpleTestCase):
    """The `defender_exclusion_snippet` helper turns a Windows Defender exclusion
    registry line into a FRST `PowerShell:` Remove-MpPreference directive."""

    # (old test name, line, expected snippet)
    EQUAL_CASES = [
        (
            'paths_exclusion',
            r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths"
            r"|C:\Users\Oskar\AppData\Local\Temp",
            'PowerShell: Remove-MpPreference -ExclusionPath '
            r'"C:\Users\Oskar\AppData\Local\Temp"',
        ),
        (
            'extensions_exclusion',
            r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Extensions|exe",
            'PowerShell: Remove-MpPreference -ExclusionExtension "exe"',
        ),
        (
            'processes_exclusion',
            r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Processes|rundll32.exe",
            'PowerShell: Remove-MpPreference -ExclusionProcess "rundll32.exe"',
        ),
        (
            'ipaddresses_exclusion',
            r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\IpAddresses|10.0.0.5",
            'PowerShell: Remove-MpPreference -ExclusionIpAddress "10.0.0.5"',
        ),
        (
            'trailing_attention_marker_stripped',
            r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Processes"
            r"|powershell.exe <==== ATTENTION",
            'PowerShell: Remove-MpPreference -ExclusionProcess "powershell.exe"',
        ),
        (
            # TemporaryPaths has no Remove-MpPreference parameter — remove the single
            # exclusion via FRST's native DeleteValue directive (path = value name).
            'temporarypaths_uses_deletevalue',
            r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\TemporaryPaths|C:\foo",
            r"DeleteValue: HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\TemporaryPaths|C:\foo",
        ),
        (
            'temporarypaths_deletevalue_ignores_trailing_marker',
            r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\TemporaryPaths"
            r"|C:\foo <==== ATTENTION",
            r"DeleteValue: HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\TemporaryPaths|C:\foo",
        ),
        (
            'temporarypaths_default_value_leaves_name_empty',
            r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\TemporaryPaths|(Default)",
            r"DeleteValue: HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\TemporaryPaths|",
        ),
        (
            'temporarypaths_empty_value_leaves_name_empty',
            r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\TemporaryPaths|",
            r"DeleteValue: HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\TemporaryPaths|",
        ),
    ]

    def test_snippet(self):
        for name, line, expected in self.EQUAL_CASES:
            with self.subTest(name):
                self.assertEqual(defender_exclusion_snippet(line), expected)

    # (old test name, line, text the snippet must contain)
    CONTAINS_CASES = [
        (
            'value_with_spaces_is_quoted_intact',
            r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths|F:\Vortex Mods",
            r'-ExclusionPath "F:\Vortex Mods"',
        ),
        (
            'wildcard_value_passes_through',
            r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths"
            r"|C:\Users\*\AppData\Local\com.celemony.melodyne\Separations",
            r'"C:\Users\*\AppData\Local\com.celemony.melodyne\Separations"',
        ),
        (
            'type_lookup_is_case_insensitive',
            r"hklm\software\microsoft\windows defender\exclusions\paths|C:\foo",
            '-ExclusionPath "C:\\foo"',
        ),
    ]

    def test_snippet_contains(self):
        for name, line, expected in self.CONTAINS_CASES:
            with self.subTest(name):
                self.assertIn(expected, defender_exclusion_snippet(line))

    def test_real_username_is_preserved(self):
        # The value must be literal — never normalized to "username" — so the
        # fixlist removes the exclusion on the actual machine.
        line = (
            r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths"
            r"|C:\Users\Oskar\AppData\Local\Temp"
        )
        snippet = defender_exclusion_snippet(line)
        self.assertIn(r"C:\Users\Oskar\AppData\Local\Temp", snippet)
        self.assertNotIn("username", snippet)

    # (old test name, line)
    NONE_CASES = [
        ('truly_unknown_exclusion_type_returns_none', r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Bogus|C:\foo"),
        ('non_defender_line_returns_none', r"HKLM\...\Run: [TestApp] => C:\test.exe"),
        ('non_defender_line_returns_none', ""),
        ('non_defender_line_returns_none', None),
    ]

    def test_returns_none(self):
        for name, line in self.NONE_CASES:
            with self.subTest(name, line=line):
                self.assertIsNone(defender_exclusion_snippet(line))


class DefenderExclusionAnalyzerFlagTests(TestCase):
    """`analyze_log_text` attaches the snippet as `fixlist_replacement` so the
    frontend can insert it into the Fixlist instead of the raw line."""

    def setUp(self):
        invalidate_rule_buckets_cache()

    def _line_result(self, line):
        result = analyze_log_text(line)
        self.assertEqual(len(result["lines"]), 1)
        return result["lines"][0]

    def test_exclusion_line_sets_fixlist_replacement(self):
        line = (
            r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths"
            r"|C:\Users\Oskar\AppData\Local\Temp"
        )
        result = self._line_result(line)
        self.assertEqual(
            result["fixlist_replacement"],
            'PowerShell: Remove-MpPreference -ExclusionPath '
            r'"C:\Users\Oskar\AppData\Local\Temp"',
        )

    def test_ordinary_line_has_no_fixlist_replacement(self):
        line = (
            r"HKLM\...\Run: [Virtual Pet] => "
            r"C:\Program Files\ASUS\Virtual Pet\Virtual Pet.exe "
            r"[33712544 2026-01-17] (ASUSTeK COMPUTER INC. -> ASUSTeK Computer Inc.)"
        )
        result = self._line_result(line)
        self.assertIsNone(result["fixlist_replacement"])


class DefenderExclusionPathTests(TestCase):
    """`defender_exclusion_path` pulls the excluded path off the line, and the
    analyzer exposes it as the `filepath` component for the line copy menu."""

    KEY = r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions"

    def setUp(self):
        invalidate_rule_buckets_cache()

    # (old test name, line, expected path)
    PATH_CASES = [
        (
            'paths_value_is_returned_literally',
            rf"{KEY}\Paths|C:\Users\SamRo\AppData\Roaming\Current\Keywords.exe",
            r"C:\Users\SamRo\AppData\Roaming\Current\Keywords.exe",
        ),
        (
            'path_with_spaces_and_trailing_marker',
            rf"{KEY}\Paths|C:\Program Files\Black Tree Gaming Ltd\Vortex <==== ATTENTION",
            r"C:\Program Files\Black Tree Gaming Ltd\Vortex",
        ),
        ('temporarypaths_value', rf"{KEY}\TemporaryPaths|C:\foo", r"C:\foo"),
        ('processes_only_when_a_full_path', rf"{KEY}\Processes|C:\Tools\evil.exe", r"C:\Tools\evil.exe"),
    ]

    def test_returns_path(self):
        for name, line, expected in self.PATH_CASES:
            with self.subTest(name, line=line):
                self.assertEqual(defender_exclusion_path(line), expected)

    # (old test name, line)
    NONE_CASES = [
        ('temporarypaths_value', rf"{KEY}\TemporaryPaths|(Default)"),
        ('temporarypaths_value', rf"{KEY}\TemporaryPaths|"),
        ('processes_only_when_a_full_path', rf"{KEY}\Processes|rundll32.exe"),
        ('non_path_types_return_none', rf"{KEY}\Extensions|exe"),
        ('non_path_types_return_none', rf"{KEY}\IpAddresses|10.0.0.5"),
        ('non_path_types_return_none', r"HKLM\...\Run: [TestApp] => C:\test.exe"),
        ('non_path_types_return_none', None),
    ]

    def test_returns_none(self):
        for name, line in self.NONE_CASES:
            with self.subTest(name, line=line):
                self.assertIsNone(defender_exclusion_path(line))

    def test_analyzer_exposes_path_as_filepath_component(self):
        line = rf"{self.KEY}\Paths|C:\ProgramData\opra.exe"
        components = analyze_log_text(line)["lines"][0]["components"]
        self.assertEqual(components.get("filepath"), r"C:\ProgramData\opra.exe")

    def test_analyzer_omits_filepath_for_extension_exclusion(self):
        components = analyze_log_text(rf"{self.KEY}\Extensions|exe")["lines"][0]["components"]
        self.assertNotIn("filepath", components)
