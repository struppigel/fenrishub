"""Tests for the path-denormalization helpers used by rule highlighting.

Background: rules built from FRST log lines store filepath in normalized form
(`C:\\Users\\username\\...`, drive forced to C:, Firefox profile name → "profile").
The literal stored value no longer appears in the original line, so a plain
substring match misses it. `find_value_position` falls back to a regex built by
`_denormalize_path_pattern` that allows the normalized parts to match the
original. These tests cover the user-reported bug case (`Lucian` → only the
filename was highlighted instead of the full path).
"""

import re

from django.test import SimpleTestCase

from ..frst_extractors import (
    _ALL_EXTRACTORS,
    _PATH_EXTRACTORS,
    _denormalize_path_pattern,
    extract_custom_appcompatflags,
    extract_frst_service,
    extract_installed_software,
    find_value_position,
)


class FindValuePositionTests(SimpleTestCase):
    """The user's reported bug: normalized rule.filepath should still locate
    the original path inside source_text after normalize_path() rewrites."""

    # (old test name, stored value, source line, expected span text); field_name="filepath"
    SPAN_CASES = [
        (
            'literal_match_returns_span',
            "C:\\ProgramData\\Zam",
            "prefix C:\\ProgramData\\Zam suffix",
            "C:\\ProgramData\\Zam",
        ),
        (
            # Reproduces user example #2: rule stored "username", line has "Lucian".
            'username_normalization_matches_original_user',
            r"C:\Users\username\Raxec",
            r"2026-04-14 18:05 - 2026-04-14 18:05 - 000000000 ____D "
            r"C:\Users\Lucian\Raxec",
            r"C:\Users\Lucian\Raxec",
        ),
        (
            # normalize_path rewrites "C:\Users\Default User" to "C:\Users\username";
            # with no backslash after the user, the name runs to the end of the path.
            'path_ending_in_the_user_folder_matches_the_original_user',
            r"C:\Users\username",
            r"2026-07-20 12:10 - 2026-07-20 12:10 - 000000000 _SHDL C:\Users\Default User",
            r"C:\Users\Default User",
        ),
        (
            'path_ending_in_the_user_folder_stops_before_frst_details',
            r"C:\Users\username",
            r"Task: {9ADF6FEE} - System32\Tasks\X => C:\Users\Tuan [213708 2026-07-07] () [File not signed]",
            r"C:\Users\Tuan",
        ),
        (
            # normalize_path forces the drive to C:; original line had D:.
            'drive_letter_normalization_matches_other_drive',
            r"C:\Tools\bad.exe",
            "FRST line referring to D:\\Tools\\bad.exe",
            "D:\\Tools\\bad.exe",
        ),
        (
            'firefox_profile_normalization_matches_actual_profile',
            r"C:\Users\username\AppData\Roaming\Mozilla\Firefox\Profiles\profile\extensions",
            r"FF Extension at "
            r"C:\Users\Lucian\AppData\Roaming\Mozilla\Firefox\Profiles\abc123.default-release\extensions",
            r"C:\Users\Lucian\AppData\Roaming\Mozilla\Firefox\Profiles\abc123.default-release\extensions",
        ),
        (
            'chromium_profile_normalization_matches_numbered_profile',
            r"c:\users\username\appdata\local\google\chrome\user data\profile\extensions\fheoggkfdfchfphceeifdbepaooicaho",
            r"CHR Extension: (McAfee WebAdvisor) - "
            r"C:\Users\jsnip\AppData\Local\Google\Chrome\User Data\Profile 2\Extensions\fheoggkfdfchfphceeifdbepaooicaho",
            r"C:\Users\jsnip\AppData\Local\Google\Chrome\User Data\Profile 2\Extensions\fheoggkfdfchfphceeifdbepaooicaho",
        ),
        (
            'chromium_profile_normalization_matches_default_profile',
            r"c:\users\username\appdata\local\google\chrome\user data\profile\extensions\fheoggkfdfchfphceeifdbepaooicaho",
            r"CHR Extension: (X) - "
            r"C:\Users\jsnip\AppData\Local\Google\Chrome\User Data\Default\Extensions\fheoggkfdfchfphceeifdbepaooicaho",
            r"C:\Users\jsnip\AppData\Local\Google\Chrome\User Data\Default\Extensions\fheoggkfdfchfphceeifdbepaooicaho",
        ),
        (
            'chromium_profile_normalization_matches_edge',
            r"c:\users\username\appdata\local\microsoft\edge\user data\profile\extensions\abc",
            r"Edge Extension: (X) - C:\Users\jsnip\AppData\Local\Microsoft\Edge\User Data\Profile 1\Extensions\abc",
            r"C:\Users\jsnip\AppData\Local\Microsoft\Edge\User Data\Profile 1\Extensions\abc",
        ),
        (
            'chromium_profile_normalization_matches_brave',
            r"c:\users\username\appdata\local\bravesoftware\brave-browser\user data\profile\extensions\abc",
            r"BRA Extension: (X) - C:\Users\jsnip\AppData\Local\BraveSoftware\Brave-Browser\User Data\Default\Extensions\abc",
            r"C:\Users\jsnip\AppData\Local\BraveSoftware\Brave-Browser\User Data\Default\Extensions\abc",
        ),
        (
            'chromium_profile_normalization_matches_vivaldi',
            r"c:\users\username\appdata\local\vivaldi\user data\profile\extensions\abc",
            r"VIV Extension: (X) - C:\Users\Sammy\AppData\Local\Vivaldi\User Data\Default\Extensions\abc",
            r"C:\Users\Sammy\AppData\Local\Vivaldi\User Data\Default\Extensions\abc",
        ),
    ]

    def test_returns_original_span(self):
        for name, value, source, expected in self.SPAN_CASES:
            with self.subTest(name):
                result = find_value_position(value, source, field_name="filepath")
                self.assertIsNotNone(result)
                start, end = result
                self.assertEqual(source[start:end], expected)

    def test_literal_match_is_case_insensitive(self):
        source = "row C:\\Program Files\\App\\thing.exe"
        result = find_value_position("c:\\program files\\app\\thing.exe", source, field_name="filepath")
        self.assertIsNotNone(result)
        start, end = result
        self.assertEqual(source[start:end].lower(), "c:\\program files\\app\\thing.exe")

    # (old test name, stored value, source line, field_name)
    NONE_CASES = [
        ('empty_value_returns_none', "", "anything", "filepath"),
        ('empty_source_returns_none', "C:\\foo", "", "filepath"),
        ('no_match_returns_none', "C:\\absent", "totally unrelated text", "filepath"),
        (
            # `name` shouldn't be treated as a path; if literal misses, return None.
            # Stored normalized value is "username" — literal match would succeed,
            # so use a value that doesn't appear at all but resembles a path.
            'non_path_field_does_not_use_fuzzy_fallback',
            r"C:\Users\username\Raxec",
            "Some line with username Lucian on it",
            "name",
        ),
    ]

    def test_returns_none(self):
        for name, value, source, field_name in self.NONE_CASES:
            with self.subTest(name):
                self.assertIsNone(find_value_position(value, source, field_name=field_name))

    def test_filename_field_also_uses_fuzzy_fallback(self):
        # `filename` is also a path-bearing field per the helper's contract.
        source = r"C:\Users\Lucian\Raxec"
        result = find_value_position(
            r"C:\Users\username\Raxec", source, field_name="filename"
        )
        self.assertIsNotNone(result)


class DenormalizePathPatternTests(SimpleTestCase):
    def test_returns_none_for_empty_input(self):
        self.assertIsNone(_denormalize_path_pattern(""))
        self.assertIsNone(_denormalize_path_pattern(None))

    # (old test name, normalized value, original text the pattern must find)
    MATCH_CASES = [
        ('pattern_matches_user_substitution', r"C:\Users\username\Raxec", r"C:\Users\Lucian\Raxec"),
        ('pattern_matches_any_drive_letter', r"C:\Tools\bad.exe", r"D:\Tools\bad.exe"),
        ('pattern_matches_any_drive_letter', r"C:\Tools\bad.exe", r"E:\Tools\bad.exe"),
    ] + [
        (
            'pattern_matches_chromium_profile_variants',
            r"c:\users\username\appdata\local\google\chrome\user data\profile\extensions\abc",
            original,
        )
        for original in (
            r"C:\Users\jsnip\AppData\Local\Google\Chrome\User Data\Default\Extensions\abc",
            r"C:\Users\jsnip\AppData\Local\Google\Chrome\User Data\Profile 2\Extensions\abc",
            r"C:\Users\jsnip\AppData\Local\Google\Chrome\User Data\Profile 17\Extensions\abc",
            r"C:\Users\jsnip\AppData\Local\Google\Chrome\User Data\Guest Profile\Extensions\abc",
        )
    ]

    def test_pattern_matches_original(self):
        for name, normalized, original in self.MATCH_CASES:
            with self.subTest(name, original=original):
                pattern = _denormalize_path_pattern(normalized)
                self.assertIsNotNone(pattern)
                self.assertIsNotNone(
                    re.search(pattern, original, re.IGNORECASE),
                    f"pattern should match {original!r}",
                )

    def test_pattern_does_not_overmatch(self):
        pattern = _denormalize_path_pattern(r"C:\Users\username\Raxec")
        # Any user, but the trailing component must still match literally.
        self.assertIsNone(re.search(pattern, r"C:\Users\Lucian\Different", re.IGNORECASE))

class ExtractorRegistryTests(SimpleTestCase):
    """Guard against accidentally dropping an extractor from the registry tables
    or wiring up a path-eligible extractor that yields no filepath."""

    def test_all_extractors_count(self):
        self.assertEqual(len(_ALL_EXTRACTORS), 22)

    def test_path_extractors_excludes_non_path_yielders(self):
        from ..frst_extractors import extract_frst_scheduled_task_command
        self.assertNotIn(extract_installed_software, _PATH_EXTRACTORS)
        self.assertNotIn(extract_custom_appcompatflags, _PATH_EXTRACTORS)
        self.assertNotIn(extract_frst_scheduled_task_command, _PATH_EXTRACTORS)
        self.assertEqual(len(_PATH_EXTRACTORS), len(_ALL_EXTRACTORS) - 3)

    def test_path_extractors_preserves_order(self):
        # _PATH_EXTRACTORS must be a strict subsequence of _ALL_EXTRACTORS so
        # first-match-wins semantics carry over from get_frst_entry.
        path_iter = iter(_PATH_EXTRACTORS)
        current = next(path_iter, None)
        for fn in _ALL_EXTRACTORS:
            if fn is current:
                current = next(path_iter, None)
        self.assertIsNone(current)

    def test_known_extractor_present(self):
        self.assertIn(extract_frst_service, _ALL_EXTRACTORS)

    def test_analyzer_parser_order_covers_every_extractor(self):
        # Rules are saved through get_frst_entry (_ALL_EXTRACTORS) but matched
        # through the analyzer's PARSER_ORDER. An extractor missing from the
        # latter saves parsed rules that only ever match via the filepath
        # fallback (as happened to onemonth and .job task lines).
        from ..analyzer import PARSER_ORDER
        self.assertEqual(set(PARSER_ORDER), set(_ALL_EXTRACTORS))
