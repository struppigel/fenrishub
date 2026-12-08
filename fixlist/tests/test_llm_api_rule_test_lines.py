"""The rule dry run on given lines (/api/v1/rules/test/ with `lines`, API 10):
the candidate runs on the lines instead of stored logs, and a script that raised
on a line says so on that line, matched or not."""

from django.contrib.auth.models import Group

from ..views.api_auth import API_VERSION, API_VERSION_HEADER
from .factories import make_rule, make_uploaded_log
from .test_llm_api_rules_test import TASK_LINE, RuleApiBase

RANDOM_LINE = (
    r"HKU\S-1-5-21-1\...\Run: [Updater] => C:\Users\Bob\AppData\Roaming\Microsoft\jdhf73hdk29.exe"
    r" [123456 2024-01-02] (Evil Corp) [File not signed]"
)
CLEAN_LINE = (
    r"R2 GoogleUpdater; C:\Program Files\Google\GoogleUpdater\updater.exe"
    r" [4721976 2024-05-01] (Google LLC -> Google LLC)"
)


class RuleTestOnLinesTests(RuleApiBase):
    def make_moderator(self):
        group, _ = Group.objects.get_or_create(name='moderator')
        self.user.groups.add(group)

    def test_api_version_is_10(self):
        self.assertGreaterEqual(API_VERSION, 10)
        response = self.post('api_v1_rule_test', {
            'source_text': 'evil', 'match_type': 'substring', 'status': 'B', 'lines': ['evil'],
        })
        self.assertEqual(response[API_VERSION_HEADER], str(API_VERSION))

    def test_substring_on_lines_not_stored_logs(self):
        make_uploaded_log('log-one', content='evilthing in a log\n', log_type='FRST')
        body = self.dry_run(source_text='evilthing', match_type='substring', status='B',
                            lines=['evilthing here', 'clean line'])
        self.assertNotIn('logs_in_scope', body)
        self.assertEqual(body['matched_lines'], 1)
        self.assertEqual(body['script_errors'], 0)
        first, second = body['lines']
        self.assertEqual(first['untrusted_line'], 'evilthing here')
        self.assertTrue(first['matched'])
        self.assertEqual(first['current_status'], '?')
        self.assertEqual(first['new_status'], 'B')
        self.assertEqual(first['outcome'], 'new_verdict')
        self.assertFalse(second['matched'])
        self.assertNotIn('outcome', second)

    def test_existing_verdict_and_parsed_entry(self):
        make_rule(TASK_LINE, status='C', match_type='parsed')
        body = self.dry_run(source_text=TASK_LINE, match_type='parsed', status='B', priority=20, lines=[TASK_LINE])
        line = body['lines'][0]
        self.assertTrue(line['matched'])
        self.assertEqual(line['current_status'], 'C')
        self.assertEqual(line['new_status'], 'B')
        self.assertEqual(line['outcome'], 'wins')
        self.assertIn('parsed', line)

    def test_script_with_helpers(self):
        self.make_moderator()
        body = self.dry_run(
            source_text='result = any(looks_random(stem(p)) for p in filepaths())',
            match_type='script', status='B', lines=[RANDOM_LINE, CLEAN_LINE],
        )
        self.assertEqual([line['matched'] for line in body['lines']], [True, False])
        self.assertEqual(body['script_errors'], 0)

    def test_script_error_on_every_line_matched_or_not(self):
        self.make_moderator()
        body = self.dry_run(
            source_text='result = company().startswith("Evil") and 1 / 0',
            match_type='script', status='B', lines=[RANDOM_LINE, CLEAN_LINE],
        )
        self.assertEqual(body['matched_lines'], 0)
        self.assertEqual(body['script_errors'], 1)
        self.assertIn('ZeroDivisionError', body['lines'][0]['script_error'])
        self.assertNotIn('script_error', body['lines'][1])

    def test_whole_log_script_runs_once(self):
        self.make_moderator()
        body = self.dry_run(source_text='result = "evil.exe" in log', match_type='script', status='A',
                            whole_log=True, lines=['first', 'C:\\x\\evil.exe'])
        self.assertTrue(body['matched'])
        self.assertNotIn('lines', body)
        broken = self.dry_run(source_text='result = undefined_name', match_type='script', status='A',
                              whole_log=True, lines=['first'])
        self.assertFalse(broken['matched'])
        self.assertIn('NameError', broken['script_error'])

    def test_script_lines_are_for_moderators_only(self):
        response = self.post('api_v1_rule_test', {
            'source_text': 'result = True', 'match_type': 'script', 'status': 'B', 'lines': ['x'],
        })
        self.assertEqual(response.status_code, 403)

    def test_bad_lines_are_400(self):
        for lines in ([], 'one line', [1, 2], ['x'] * 201):
            with self.subTest(lines=lines):
                response = self.post('api_v1_rule_test', {
                    'source_text': 'x', 'match_type': 'substring', 'status': 'B', 'lines': lines,
                })
                self.assertEqual(response.status_code, 400)

    def test_compare_rule_id_is_refused_with_lines(self):
        rule = make_rule('evilthing', status='C', match_type='substring')
        response = self.post('api_v1_rule_test', {
            'source_text': 'x', 'match_type': 'substring', 'status': 'B', 'lines': ['x'],
            'compare_rule_id': rule.pk,
        })
        self.assertEqual(response.status_code, 400)
