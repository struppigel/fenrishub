"""Placeholders in the description of alert rules (alert_text.py): what each match
type fills them with, and how the values of several matches are combined."""
import re

from django.test import SimpleTestCase, TestCase

from .. import alert_text, script_matcher
from .. import frst_extractors as ex
from ..analyzer import analyze_log_text, invalidate_rule_buckets_cache, parse_rule_line
from ..models import ClassificationRule
from .factories import make_rule, make_user

RUN_LINE = (
    r'HKU\S-1-5-21-1\...\Run: [Updater] => C:\Users\Bob\AppData\Roaming\evil.exe'
    r' [123456 2024-01-02] (Evil Corp) [File not signed]'
)


class AlertTextTests(SimpleTestCase):
    def regex_values(self, description, pattern, text):
        return alert_text.collect(
            alert_text.placeholders(description), 'regex', text, compiled=re.compile(pattern, re.MULTILINE),
        )

    def test_placeholder_names(self):
        self.assertEqual(
            alert_text.placeholders('a {LINE} b {1} c {disk} {0} { x } {a b} {}'), {'LINE', '1', 'disk'},
        )
        self.assertEqual(alert_text.placeholders(None), frozenset())

    def test_fill_leaves_unfilled_placeholders_as_written(self):
        self.assertEqual(alert_text.fill('{a} and {b}', {'a': {'x': None}}), 'x and {b}')

    def test_values_are_not_filled_again(self):
        self.assertEqual(alert_text.fill('{a} {b}', {'a': {'{b}': None}, 'b': {'x': None}}), '{b} x')

    def test_lines_go_below_each_other_and_other_values_side_by_side(self):
        values = {'LINE': {'one': None, 'two': None}, '1': {'a': None, 'b': None}}
        self.assertEqual(alert_text.fill('{1}:\n{LINE}', values), 'a, b:\none\ntwo')

    def test_many_and_long_values_are_cut(self):
        values = self.regex_values('{1}', r'x(\d+)', ' '.join(f'x{n}' for n in range(13)))
        text = alert_text.fill('{1}', values)
        self.assertEqual(text, '0, 1, 2, 3, 4, 5, 6, 7, 8, 9, +3 more')
        [value] = self.regex_values('{1}', r'(y+)', 'y' * 1000)['1']
        self.assertEqual(value, 'y' * alert_text.MAX_VALUE_LENGTH + '...')

    def test_optional_group_without_a_value(self):
        values = self.regex_values('{1} {2}', r'a(b)?(c)', 'ac')
        self.assertEqual(alert_text.fill('{1} {2}', values), '{1} c')

    def test_line_is_every_line_a_match_spans(self):
        values = self.regex_values('{LINE}', r'two\nthree', 'one\nxx two\nthree yy\nfour')
        self.assertEqual(list(values['LINE']), ['xx two\nthree yy'])
        values = self.regex_values('{LINE}', r'two\n', 'one\ntwo\nthree')
        self.assertEqual(list(values['LINE']), ['two'])

    def test_unknown_placeholders(self):
        check = alert_text.unknown_placeholders
        self.assertEqual(check('{LINE} {1} {disk} {2}', 'regex', [r'(?P<disk>x)']), ['2'])
        self.assertEqual(check('{LINE} {1}', 'substring', ['x']), ['1'])
        self.assertEqual(check('{1} {name}', 'script', ['result = True']), [])
        self.assertEqual(check('{1}', 'regex', ['(']), [])    # refused elsewhere
        self.assertIsNone(alert_text.placeholder_warning('B', '{1}', 'substring', ['x']))
        self.assertIn('{1}', alert_text.placeholder_warning('A', '{1}', 'substring', ['x']))


class ScriptGroupsTests(SimpleTestCase):
    def values(self, source, line='disk Harddisk0 bad', wanted=('LINE', 'MATCH', '1', '2', 'disk')):
        code = script_matcher.compile_script(source)
        groups = script_matcher.script_groups(code, line)
        found = alert_text.script_values(frozenset(wanted), groups, line)
        return {name: list(values) for name, values in found.items()}

    def test_re_match(self):
        found = self.values('groups = re.search(r"(?P<disk>Harddisk\\d)", line)\nresult = bool(groups)')
        self.assertEqual(found, {
            'LINE': ['disk Harddisk0 bad'], 'MATCH': ['Harddisk0'], '1': ['Harddisk0'], 'disk': ['Harddisk0'],
        })

    def test_dict_and_list(self):
        self.assertEqual(self.values('result = True\ngroups = {"disk": "a"}')['disk'], ['a'])
        found = self.values('result = True\ngroups = ["a", "b"]')
        self.assertEqual((found['1'], found['2']), (['a'], ['b']))
        self.assertEqual(found['MATCH'], ['disk Harddisk0 bad'])

    def test_several_hits(self):
        self.assertEqual(self.values('result = True\ngroups = [{"disk": "a"}, {"disk": "b"}]')['disk'], ['a', 'b'])
        self.assertEqual(
            self.values('result = True\ngroups = re.finditer(r"(\\w)a", line)', 'xa ya')['1'], ['x', 'y'],
        )

    def test_nothing_usable_still_has_the_line(self):
        for source in ('result = True', 'result = True\ngroups = None', 'result = True\ngroups = line.upper'):
            with self.subTest(source=source):
                self.assertEqual(self.values(source), {
                    'LINE': ['disk Harddisk0 bad'], 'MATCH': ['disk Harddisk0 bad'],
                })


class AnalyzedAlertTextTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = make_user('alice')

    def setUp(self):
        invalidate_rule_buckets_cache()

    def alert(self, source_text, match_type, description, **fields):
        return make_rule(
            source_text, status='A', match_type=match_type, description=description, owner=self.user, **fields,
        )

    def messages(self, log):
        return [
            warning['message'] for warning in analyze_log_text(log)['warnings']
            if warning['title'] == 'Alert rule matched'
        ]

    def test_line_and_match_of_every_match_type(self):
        text = 'M={MATCH} L={LINE}'
        path = r'C:\Users\Bob\AppData\Roaming\evil.exe'
        cases = [
            (dict(source_text=RUN_LINE, match_type='exact'), RUN_LINE),
            (dict(source_text='Evil Corp', match_type='substring'), 'Evil Corp'),
            (dict(source_text=r'ev\w+\.exe', match_type='regex'), 'evil.exe'),
            (dict(source_text='result = "evil" in line', match_type='script'), RUN_LINE),
            (dict(source_text=path, match_type='filepath', filepath=path,
                  normalized_filepath=ex.path_key(path)), path),
        ]
        for fields, match in cases:
            with self.subTest(match_type=fields['match_type']):
                rule = self.alert(description=text, **fields)
                self.assertEqual(self.messages(RUN_LINE), [f'M={match} L={RUN_LINE}'])
                rule.delete()
                invalidate_rule_buckets_cache()

        parsed = parse_rule_line(RUN_LINE, status='A', source_name='test')
        ClassificationRule.objects.create(owner=self.user, **{**parsed, 'description': text})
        invalidate_rule_buckets_cache()
        self.assertEqual(self.messages(RUN_LINE), [f'M={RUN_LINE} L={RUN_LINE}'])

    def test_matches_of_all_lines_and_rules_with_one_description_are_combined(self):
        text = 'Disk {disk} has bad blocks'
        first = self.alert(r'bad: (?P<disk>Harddisk\d)', 'regex', text)
        second = self.alert(r'broken: (?P<disk>Harddisk\d)', 'regex', text)
        whole = self.alert(r'dead: (?P<disk>\w+)', 'regex', text, whole_log=True)

        payload = analyze_log_text('bad: Harddisk0\nbad: Harddisk0\nbroken: Harddisk2\ndead: Harddisk3')

        [warning] = [w for w in payload['warnings'] if w['title'] == 'Alert rule matched']
        self.assertCountEqual(warning['message'][5:-15].split(', '), ['Harddisk0', 'Harddisk2', 'Harddisk3'])
        self.assertCountEqual(warning['rule_ids'], [first.pk, second.pk, whole.pk])
        # A line shows its own values only.
        self.assertTrue(any('Disk Harddisk2 has' in reason for reason in payload['lines'][2]['reasons']))
        self.assertFalse(any('Harddisk0' in reason for reason in payload['lines'][2]['reasons']))

    def test_block_rule(self):
        from ..rule_test_service import build_rule_test_results
        result = build_rule_test_results(
            ['disk (\\d)'], 'A', 'regex', ['bad disk 7'], match_unit='block', alert_description='{1}: {LINE}',
        )
        self.assertEqual(result['results'][0]['alert_text'], '7: bad disk 7')

    def test_whole_log_script(self):
        self.alert('groups = re.search(r"bad (\\w+)", log)\nresult = bool(groups)', 'script',
                   '{1} in {LINE}', whole_log=True)
        self.assertEqual(self.messages('one\nvery bad thing here\ntwo'), ['thing in very bad thing here'])

    def test_without_a_description_the_pattern_is_shown_as_it_is(self):
        self.alert(r'a{2}(b)', 'regex', '')
        self.assertEqual(self.messages('xaabx'), [r'a{2}(b)'])

    def test_html_in_a_value_stays_text(self):
        self.alert(r'name=(.+)', 'regex', 'got {1}')
        self.assertEqual(self.messages('name=<img src=x>'), ['got <img src=x>'])
