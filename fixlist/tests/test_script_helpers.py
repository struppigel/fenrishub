"""The built-in helpers of script rules: `looks_random` / `randomness` (the
random-name character model), `stem`, and the accessors of the current line's
parser output (`filepath()`, `company()`, ...)."""

from django.test import SimpleTestCase, TestCase

from .. import script_matcher
from ..analyzer import LineFeatures, analyze_log_text, inspect_line_matches, invalidate_rule_buckets_cache
from ..frst_extractors import FrstEntry
from ..models import ClassificationRule, Fact, FactRule
from ..random_name_model import looks_random, randomness
from .factories import make_rule
from .fact_rules_shared import FactRulesMixin
from .log_analyzer_api_shared import LogAnalyzerApiBaseTestCase

RANDOM_LINE = (
    r"HKU\S-1-5-21-1\...\Run: [Updater] => C:\Users\Bob\AppData\Roaming\Microsoft\jdhf73hdk29.exe"
    r" [123456 2024-01-02] (Evil Corp) [File not signed]"
)
CLEAN_LINE = (
    r"R2 GoogleUpdater; C:\Program Files\Google\GoogleUpdater\updater.exe"
    r" [4721976 2024-05-01] (Google LLC -> Google LLC)"
)
RANDOM_NAME_SCRIPT = "result = any(looks_random(stem(p)) for p in filepaths())"


def _run(source, text, **kwargs):
    matched, error = script_matcher.run_script(script_matcher.compile_script(source), text, **kwargs)
    if error:
        raise AssertionError(error)
    return matched


def _value(expression, text, **kwargs):
    """What `expression` gives in a line script about `text` (as a match test)."""
    return _run(f"result = {expression}", text, **kwargs)


class RandomNameModelTests(SimpleTestCase):
    def test_scores_match_the_fact_rule_it_came_from(self):
        # Computed with the inline script of the "last path part random-looking" fact rule.
        expected = {
            "svchost": -0.6286, "Microsoft Edge": -2.0714, "xkqzvbtwplr": 1.8227,
            "a8F3kQ9zLmw": 2.2509, "\u00dcberpr\u00fcfung": -1.0182,
            "\u041f\u0440\u0438\u0432\u0435\u0442 \u043c\u0438\u0440": -3.3850,
            "{4F3A-11}": 3.9544, "setup (1)": 0.4311, "tmp4a8f.tmp": 0.9891,
        }
        for name, score in expected.items():
            with self.subTest(name=name):
                self.assertAlmostEqual(randomness(name), score, places=4)

    def test_random_names(self):
        for name in ("xkqzvbtwplr", "a8F3kQ9zLmw", "jdhf73hdk29", "ZJXKQWPV", "qwrtzpsdfg"):
            with self.subTest(name=name):
                self.assertTrue(looks_random(name))

    def test_clean_names(self):
        for name in ("svchost", "Microsoft Edge", "chrome_proxy", "OneDriveSetup", "WindowsPowerShell",
                     "AdobeARM", "GoogleUpdate"):
            with self.subTest(name=name):
                self.assertFalse(looks_random(name))

    def test_short_text_and_known_clean_names_never_look_random(self):
        self.assertFalse(looks_random("xq7z"))
        self.assertFalse(looks_random(""))
        self.assertFalse(looks_random(None))
        self.assertEqual(randomness(""), 0.0)
        self.assertGreaterEqual(randomness("nvlddmkm"), 0.7)
        self.assertFalse(looks_random("nvlddmkm"))
        self.assertFalse(looks_random("NVLDDMKM"))

    def test_the_text_is_judged_as_given_with_its_extension(self):
        # Dropping a file extension is the script's job (stem), never looks_random's.
        self.assertNotAlmostEqual(randomness("xkqzvbtwplr.exe"), randomness("xkqzvbtwplr"), places=4)
        self.assertAlmostEqual(randomness("tmp4a8f.tmp"), 0.9891, places=4)
        self.assertAlmostEqual(randomness("tmp4a8f"), 1.9214, places=4)

    def test_threshold(self):
        self.assertTrue(looks_random("setup (1)", threshold=0.4))
        self.assertFalse(looks_random("xkqzvbtwplr", threshold=2.0))


class StemTests(SimpleTestCase):
    def test_last_part_without_extension(self):
        self.assertEqual(script_matcher.stem(r"C:\Users\x\AppData\abc123.exe"), "abc123")
        self.assertEqual(script_matcher.stem(r"C:\Program Files\Some Folder\\"), "Some Folder")
        self.assertEqual(script_matcher.stem("C:/x/archive.tar.gz"), "archive.tar")
        self.assertEqual(script_matcher.stem("plainname"), "plainname")
        self.assertEqual(script_matcher.stem(""), "")
        self.assertEqual(script_matcher.stem(None), "")


class LineHelperTests(SimpleTestCase):
    def test_parsed_fields_of_a_line(self):
        self.assertTrue(_value(r'filepath() == "C:\\Users\\username\\AppData\\Roaming\\Microsoft\\jdhf73hdk29.exe"',
                               RANDOM_LINE))
        self.assertTrue(_value('filename() == "jdhf73hdk29.exe"', RANDOM_LINE))
        self.assertTrue(_value('name() == "Updater"', RANDOM_LINE))
        self.assertTrue(_value('company() == "Evil Corp"', RANDOM_LINE))
        self.assertTrue(_value('entry_type() == "runkey"', RANDOM_LINE))
        self.assertTrue(_value("not_signed()", RANDOM_LINE))
        self.assertFalse(_value("not_signed()", CLEAN_LINE))
        self.assertTrue(_value('company() == "Google LLC -> Google LLC"', CLEAN_LINE))
        self.assertTrue(_value('entry_type() == "service"', CLEAN_LINE))

    def test_random_file_name_script(self):
        self.assertTrue(_run(RANDOM_NAME_SCRIPT, RANDOM_LINE))
        self.assertFalse(_run(RANDOM_NAME_SCRIPT, CLEAN_LINE))

    def test_a_line_without_parser_output(self):
        text = "just some text"
        for expression in ('filepath() == ""', 'filename() == ""', 'company() == ""', 'name() == ""',
                           'entry_type() == ""', "filepaths() == []", "not not_signed()"):
            with self.subTest(expression=expression):
                self.assertTrue(_value(expression, text))

    def test_given_features_are_read_instead_of_the_text(self):
        # A Spor line: the analyzer passes its Spor path and its block's entry.
        entry = FrstEntry(name="xyz", filepath=r"C:\a\from_entry.exe", company="Co", entry_type="spor_run")
        features = LineFeatures((), r"C:\Temp\qwrtzpsdfg.dll", (entry,))
        self.assertTrue(_value(r'filepath() == "C:\\Temp\\qwrtzpsdfg.dll"', "  sub line", features=features))
        self.assertTrue(_value(r'filepaths() == ["C:\\Temp\\qwrtzpsdfg.dll", "C:\\a\\from_entry.exe"]',
                               "  sub line", features=features))
        self.assertTrue(_value('company() == "Co" and entry_type() == "spor_run"', "  sub line", features=features))
        self.assertTrue(_run(RANDOM_NAME_SCRIPT, "  sub line", features=features))

    def test_whole_log_scripts_have_no_line(self):
        for expression in ('filepath() == ""', "filepaths() == []", 'company() == ""'):
            with self.subTest(expression=expression):
                self.assertTrue(_value(expression, RANDOM_LINE, var_name="log"))
        self.assertTrue(_value('looks_random(stem("C:\\\\x\\\\xkqzvbtwplr.exe"))', "", var_name="log"))

    def test_helpers_pass_save_time_validation(self):
        evaluation = script_matcher.evaluate_script(RANDOM_NAME_SCRIPT, sample_lines=[RANDOM_LINE, CLEAN_LINE])
        self.assertTrue(evaluation["compile_ok"])
        self.assertIsNone(evaluation["runtime_error"])
        self.assertFalse(evaluation["is_slow"])


class ScriptHelperAnalyzerTests(TestCase):
    def setUp(self):
        invalidate_rule_buckets_cache()

    def test_classification_rule_with_helpers(self):
        make_rule(RANDOM_NAME_SCRIPT, status=ClassificationRule.STATUS_MALWARE,
                  match_type=ClassificationRule.MATCH_SCRIPT)
        invalidate_rule_buckets_cache()
        self.assertEqual(inspect_line_matches(RANDOM_LINE)["dominant_status"], ClassificationRule.STATUS_MALWARE)
        self.assertEqual(inspect_line_matches(CLEAN_LINE)["dominant_status"], "?")


class ScriptHelperFactTests(FactRulesMixin, LogAnalyzerApiBaseTestCase):
    def test_fact_rule_with_helpers(self):
        fact = Fact.objects.create(name="random-looking file name")
        self._fact_rule(RANDOM_NAME_SCRIPT, fact=fact, match_type=FactRule.MATCH_SCRIPT)
        payload = analyze_log_text("\n".join([CLEAN_LINE, RANDOM_LINE]))
        found = {item["id"]: item for item in payload.get("facts", [])}
        self.assertEqual(found[fact.pk]["line_indexes"], [1])
