"""Alert rules (status A): they fire wherever they match, whatever other rules
match the line, and never decide its verdict. Their priority only orders the
colours, which each rule can turn off."""
import json

from django.test import TestCase
from django.urls import reverse

from ..analyzer import analyze_log_text, inspect_line_matches, invalidate_rule_buckets_cache, parse_rule_line
from ..log_highlighting import apply_analysis_statuses, highlight_log, iter_lines
from ..models import ClassificationRule
from ..rule_test_service import build_rule_test_results, summarize_rule_test
from ..status_types import line_statuses
from .factories import make_rule, make_superuser, make_uploaded_log, make_user
from .test_llm_api_rules_test import RuleApiBase

LINE = 'some evil.exe line'
SERVICE_LINE = (
    r'R3 ProtoVPN Service; C:\Program Files\Proton\VPN\v4.3.13\ProtoVPNService.exe '
    r'[477424 2026-03-06] (Proto AG -> ProtoVPN)'
)
PATH_LINE = (
    r'2026-03-18 13:45 - 2026-03-18 13:45 - 000000000 ____D '
    r'C:\Program Files\Proton\VPN\v4.3.13\ProtoVPNService.exe'
)


class AlertBase(TestCase):
    def setUp(self):
        invalidate_rule_buckets_cache()
        self.user = make_user('alice')

    def rule(self, source_text=LINE, status='C', match_type='exact', **fields):
        return make_rule(source_text, status=status, match_type=match_type, owner=self.user, **fields)

    def alert(self, source_text='evil.exe', match_type='substring', description='look at this', **fields):
        return self.rule(source_text, 'A', match_type, description=description, **fields)

    @staticmethod
    def messages(payload):
        return [w['message'] for w in payload['warnings'] if w['title'] == 'Alert rule matched']


class AlertMatchingTests(AlertBase):
    def test_fires_under_a_rule_of_higher_priority_and_leaves_the_verdict(self):
        clean = self.rule(priority=20)
        alert = self.alert(priority=0)

        payload = analyze_log_text(LINE)

        self.assertEqual(self.messages(payload), ['look at this'])
        line = payload['lines'][0]
        self.assertEqual((line['dominant_status'], line['verdict_priority']), ('C', 20))
        self.assertEqual(line['alert_rule_ids'], [alert.pk])
        self.assertEqual(line['rule_ids'], [clean.pk, alert.pk])
        self.assertTrue(line['verdict_colors_line'])
        self.assertEqual(line_statuses(line), {'C', 'A'})

    def test_an_alert_of_the_highest_priority_hides_no_rule(self):
        self.rule('some', 'P', 'regex', priority=1)
        self.alert(priority=20)
        self.assertEqual(analyze_log_text(LINE)['lines'][0]['dominant_status'], 'P')

    def test_a_line_with_only_an_alert_is_unknown(self):
        self.alert()
        payload = analyze_log_text(LINE + '\nother')
        self.assertEqual([line['dominant_status'] for line in payload['lines']], ['?', '?'])
        self.assertEqual(payload['summary']['status_counts']['A'], 1)
        self.assertEqual(payload['summary']['status_counts']['?'], 2)

    def test_no_path_fallback_for_a_parsed_alert(self):
        parsed = parse_rule_line(SERVICE_LINE, status='A', source_name='test')
        ClassificationRule.objects.create(owner=self.user, **{**parsed, 'description': 'vpn'})
        invalidate_rule_buckets_cache()
        self.assertEqual(self.messages(analyze_log_text(SERVICE_LINE)), ['vpn'])
        self.assertEqual(self.messages(analyze_log_text(PATH_LINE)), [])

    def test_line_details_list_alerts_apart(self):
        self.rule()
        alert = self.alert(description='found {MATCH}')
        found = inspect_line_matches(LINE)
        self.assertEqual(found['dominant_status'], 'C')
        self.assertEqual([m['id'] for m in found['alert_matches']], [alert.pk])
        self.assertEqual(found['alert_matches'][0]['alert_text'], 'found evil.exe')
        self.assertNotIn(alert.pk, [m['id'] for m in found['matches'] + found['shadowed_matches']])


class AlertColorTests(AlertBase):
    def spans(self):
        line = analyze_log_text(LINE)['lines'][0]
        return line['css_class'], [(h['start'], h['end'], h['status']) for h in line['highlights']]

    def test_the_match_is_coloured_by_default(self):
        self.alert()
        self.assertEqual(self.spans(), ('status-unknown', [(5, 13, 'A')]))

    def test_priority_orders_the_colours(self):
        self.rule(priority=10)
        alert = self.alert(priority=11)
        self.assertEqual(self.spans(), ('status-c', [(5, 13, 'A')]))
        ClassificationRule.objects.filter(pk=alert.pk).update(priority=9)
        invalidate_rule_buckets_cache()
        self.assertEqual(self.spans(), ('status-c', []))

    def test_colouring_turned_off(self):
        self.alert(color_match=False)
        self.assertEqual(self.spans(), ('status-unknown', []))
        self.assertEqual(self.messages(analyze_log_text(LINE)), ['look at this'])

    def test_an_alert_over_the_whole_line_leaves_verdict_colors_line(self):
        self.rule(priority=10)
        self.alert(LINE, 'exact', priority=20)
        line = analyze_log_text(LINE)['lines'][0]
        self.assertEqual((line['css_class'], line['verdict_colors_line']), ('status-a', True))

    def test_log_page(self):
        content = (
            'Scan result of Farbar Recovery Scan Tool (FRST) (x64) Version: 01-01-2026\n'
            + SERVICE_LINE + '\n'
        )
        for color, expected in ((True, True), (False, False)):
            with self.subTest(color=color):
                rule = self.alert('ProtoVPN', color_match=color)
                result = highlight_log('FRST', content)
                apply_analysis_statuses(result, content, analyze_log_text(content))
                line = next(line for line in iter_lines(result) if line.no == 2)
                self.assertFalse(line.status)
                self.assertEqual(line.paint == 'a', expected)
                self.assertEqual(result.has_status, expected)
                rule.delete()
                invalidate_rule_buckets_cache()


class AlertPreviewTests(AlertBase):
    def test_an_alert_is_never_shadowed_or_outranked(self):
        self.rule(priority=20)
        results = build_rule_test_results(
            ['evil'], 'A', 'substring', [LINE, 'x'], alert_description='saw {MATCH}',
        )['results']
        first, second = results
        self.assertEqual((first['combined_status'], first['alert_text']), ('C', 'saw evil'))
        self.assertFalse(first['new_rule_shadowed'])
        self.assertFalse(first['new_rule_outranked'])
        self.assertNotIn('alert', second)
        summary = summarize_rule_test([first], 'A')
        self.assertEqual(summary['outcome_counts']['alert'], 1)
        self.assertEqual(summary['verdict_changes'], {})

    def test_an_existing_alert_does_not_compete(self):
        alert = self.alert(priority=20)
        [result] = build_rule_test_results([LINE], 'B', 'exact', [LINE])['results']
        self.assertEqual(result['combined_status'], 'B')
        self.assertFalse(result['new_rule_shadowed'])
        self.assertEqual([m['id'] for m in result['existing_alerts']], [alert.pk])


class AlertCountTests(AlertBase):
    def test_alerts_do_not_count_as_known(self):
        log = make_uploaded_log('counts')
        log.total_line_count = 10
        for code, count in {'C': 5, '?': 5, 'A': 3}.items():
            setattr(log, log.ANALYSIS_STATUS_FIELD_MAP[code], count)
        self.assertEqual(log.known_percent(), 50)
        self.assertEqual(log.known_percent('A'), 50)
        self.assertEqual(log.status_counts()['A'], 3)
        self.assertEqual(log.status_counts('A')['?'], 5)


class AlertFormTests(TestCase):
    def setUp(self):
        invalidate_rule_buckets_cache()
        self.admin = make_superuser()
        self.client.force_login(self.admin)

    def add(self, **fields):
        data = {'status': 'A', 'match_type': 'substring', 'source_text': 'evil', 'description': 'text',
                'color_match_present': '1', **fields}
        response = self.client.post(reverse('add_rule'), data)
        self.assertEqual(response.status_code, 302, response.content[:500])
        return ClassificationRule.objects.get(source_text='evil')

    def edit(self, rule, **fields):
        response = self.client.post(reverse('edit_rule', args=[rule.pk]), {
            'status': rule.status, 'match_type': rule.match_type, 'source_text': rule.source_text,
            'description': rule.description, 'is_enabled': 'on', 'priority': str(rule.priority), **fields,
        })
        self.assertEqual(response.status_code, 302, response.content[:500])
        rule.refresh_from_db()
        return rule

    def test_the_checkbox_is_saved(self):
        self.assertFalse(self.add().color_match)
        rule = ClassificationRule.objects.get()
        self.assertTrue(self.edit(rule, color_match_present='1', color_match='on').color_match)

    def test_a_form_without_the_checkbox_keeps_the_choice(self):
        self.assertFalse(self.edit(self.add()).color_match)

    def test_only_alert_rules_can_turn_it_off(self):
        self.assertTrue(self.add(status='B').color_match)
        rule = self.edit(ClassificationRule.objects.get(), status='A', color_match_present='1')
        self.assertFalse(rule.color_match)
        self.assertTrue(self.edit(rule, status='B', color_match_present='1').color_match)

    def test_the_page_has_the_fields(self):
        response = self.client.get(reverse('add_rule'))
        self.assertContains(response, 'name="color_match" checked')
        self.assertContains(response, 'name="color_match_present"')
        self.assertContains(response, 'id="rulePlaceholderHelp"')

    def test_preview_fills_the_text_and_warns(self):
        response = self.client.post(reverse('test_rule_api'), json.dumps({
            'status': 'A', 'match_type': 'regex', 'source_text': r'(ev\w+)', 'lines': ['an evil line'],
            'description': '{1} {2}',
        }), content_type='application/json')
        body = response.json()
        self.assertEqual(body['results'][0]['alert_text'], 'evil {2}')
        self.assertIn('{2}', body['placeholder_warning'])


class AlertApiTests(RuleApiBase):
    def test_match_lists_alerts_apart(self):
        clean = make_rule(LINE, status='C', match_type='exact')
        alert = make_rule('evil', status='A', match_type='substring', description='saw {MATCH}')
        [row] = self.post('api_v1_rule_match', {'lines': [LINE]}).json()['results']
        self.assertEqual(row['status'], 'C')
        self.assertEqual([m['rule_id'] for m in row['winning']], [clean.pk])
        [found] = row['alerts']
        self.assertEqual((found['rule_id'], found['untrusted_alert_text']), (alert.pk, 'saw evil'))

    def test_match_accepts_blank_lines(self):
        response = self.post('api_v1_rule_match', {'lines': [LINE, '']})
        self.assertEqual(response.status_code, 200)
        self.assertEqual([row['status'] for row in response.json()['results']], ['?', '?'])

    def test_a_warning_quoting_the_log_is_untrusted(self):
        make_rule('evil', status='A', match_type='substring', description='saw {LINE}')
        make_rule('some', status='A', match_type='substring', description='plain {1} text')
        make_uploaded_log('log-one', content=LINE + '\n', log_type='FRST')
        body = self.client.get(
            reverse('api_v1_upload_analysis', args=['log-one']), secure=True,
            HTTP_AUTHORIZATION=f'Bearer {self.raw}',
        ).json()
        alerts = [w for w in body['warnings'] if w['title'] == 'Alert rule matched']
        self.assertCountEqual(
            [(w.get('message'), w.get('untrusted_message')) for w in alerts],
            [(None, 'saw ' + LINE), ('plain {1} text', None)],
        )

    def test_dry_run(self):
        make_uploaded_log('log-one', content=LINE + '\n', log_type='FRST')
        body = self.dry_run(source_text=r'(evil)', match_type='regex', status='A', description='saw {1} {x}')
        [row] = body['untrusted_sample']
        self.assertEqual((row['outcome'], row['new_status']), ('alert', '?'))
        self.assertEqual(row['untrusted_alert_text'], 'saw evil {x}')
        self.assertIn('{x}', body['placeholder_warning'])
        on_lines = self.dry_run(
            source_text='evil', match_type='substring', status='A', description='saw {MATCH}', lines=[LINE],
        )
        self.assertEqual(on_lines['lines'][0]['untrusted_alert_text'], 'saw evil')

    def test_analysis_finds_alert_lines_by_status(self):
        alert = make_rule('evil', status='A', match_type='substring')
        make_rule(LINE, status='C', match_type='exact')
        make_uploaded_log('log-one', content=LINE + '\nother\n', log_type='FRST')
        url = reverse('api_v1_upload_analysis', args=['log-one'])
        for status in 'AC':
            with self.subTest(status=status):
                body = self.client.get(
                    url, {'status': status}, secure=True, HTTP_AUTHORIZATION=f'Bearer {self.raw}',
                ).json()
                self.assertEqual([line['status'] for line in body['untrusted_lines']], ['C'])
                self.assertEqual(body['untrusted_lines'][0]['alert_rule_ids'], [alert.pk])
