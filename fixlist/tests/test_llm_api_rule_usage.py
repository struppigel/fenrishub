"""Rule usage through the token API (version 9): log_count on rules, the
rule list's unused filter and usage sort, and the `rules` filter of the
upload list. Additive: requests without them are unchanged."""

from unittest import mock

from ..upload_utils import store_cached_analysis
from ..views import llm_api
from ..views.api_auth import API_VERSION_HEADER
from .factories import make_rule, make_uploaded_log
from .test_llm_api_write import ApiWriteBase
from .test_uploaded_log_rule_hits import rule_payload


class RuleUsageApiBase(ApiWriteBase):
    def setUp(self):
        super().setUp()
        # The admin has no profile: their rules count in the shared set.
        self.used = make_rule('used.exe', owner=self.admin)
        self.unused = make_rule('unused.exe', owner=self.admin)
        self.decided = self.stored('decided', self.used.pk)
        self.stored('also-decided', self.used.pk)
        self.stored('not-decided')
        make_uploaded_log('never-analyzed', content='never', log_type='FRST')

    def stored(self, upload_id, *rule_ids):
        log = make_uploaded_log(upload_id, content=upload_id, log_type='FRST')
        store_cached_analysis(log, 'shared', rule_payload([rule_ids]))
        return log


class RuleLogCountTests(RuleUsageApiBase):
    def test_version_9(self):
        self.assertGreaterEqual(int(self.get('api_v1_rules')[API_VERSION_HEADER]), 9)

    def test_list_and_get_carry_log_count(self):
        rows = {row['rule_id']: row['log_count'] for row in self.get('api_v1_rules').json()['rules']}
        self.assertEqual(rows, {self.used.pk: 2, self.unused.pk: 0})
        self.assertEqual(self.get('api_v1_rule', self.used.pk).json()['log_count'], 2)

    def test_create_and_update_carry_log_count(self):
        created = self.post('api_v1_rule_create', body={'status': 'B', 'match_type': 'substring', 'source_text': 'new.exe'})
        self.assertEqual(created.status_code, 201, created.content)
        self.assertEqual(created.json()['created'][0]['log_count'], 0)
        updated = self.post('api_v1_rule_update', self.used.pk, body={'description': 'changed'})
        self.assertEqual(updated.status_code, 200, updated.content)
        self.assertEqual(updated.json()['log_count'], 2)

    def test_unused_filter(self):
        body = self.get('api_v1_rules', data={'unused': '1'}).json()
        self.assertEqual([row['rule_id'] for row in body['rules']], [self.unused.pk])
        self.assertEqual(body['total'], 1)
        self.assertEqual(len(self.get('api_v1_rules', data={'unused': '0'}).json()['rules']), 2)

    def test_usage_sort(self):
        # The unused rule is newer, so the default sort lists it first.
        body = self.get('api_v1_rules', data={'sort': 'usage'}).json()
        self.assertEqual([(row['rule_id'], row['log_count']) for row in body['rules']], [
            (self.used.pk, 2), (self.unused.pk, 0),
        ])

    def test_bad_values(self):
        self.assertEqual(self.get('api_v1_rules', data={'unused': 'yes'}).status_code, 400)
        response = self.get('api_v1_rules', data={'sort': 'nope'})
        self.assertEqual(response.status_code, 400)
        self.assertIn('usage', response.json()['error'])

    def test_usage_options_are_charged(self):
        with mock.patch.object(llm_api, 'charge_api_units', return_value=True) as charge:
            self.get('api_v1_rules')
            charge.assert_not_called()
            self.get('api_v1_rules', data={'unused': '1', 'sort': 'usage'})
            charge.assert_called_once_with(mock.ANY, llm_api.RULE_USAGE_EXTRA_UNITS)


class UploadListRuleFilterTests(RuleUsageApiBase):
    def test_lists_the_logs_the_rule_decides(self):
        body = self.get('api_v1_uploads', data={'rules': str(self.used.pk)}).json()
        self.assertEqual(sorted(upload['upload_id'] for upload in body['uploads']), ['also-decided', 'decided'])
        self.assertEqual(body['rule_unanalyzed_count'], 1)

    def test_every_rule_must_decide(self):
        body = self.get('api_v1_uploads', data={'rules': f'{self.used.pk},{self.unused.pk}'}).json()
        self.assertEqual(body['uploads'], [])

    def test_without_rules_nothing_changes(self):
        self.assertNotIn('rule_unanalyzed_count', self.get('api_v1_uploads').json())

    def test_unknown_rules_are_an_error(self):
        for value in ('999999', 'used.exe'):
            response = self.get('api_v1_uploads', data={'rules': value})
            self.assertEqual(response.status_code, 400)
            self.assertIn(f'Unknown rule(s): {value}. list_rules shows the rules.', response.json()['error'])

    def test_non_ascii_digits_are_unknown_not_a_crash(self):
        for param in ('rules', 'facts', 'tags'):
            response = self.get('api_v1_uploads', data={param: '²'})
            self.assertEqual(response.status_code, 400, param)

    def test_too_many_rules(self):
        value = ','.join(str(self.used.pk) for _ in range(llm_api.RULES_PARAM_MAX_ITEMS + 1))
        self.assertEqual(self.get('api_v1_uploads', data={'rules': value}).status_code, 400)

    def test_rule_filter_is_charged(self):
        with mock.patch.object(llm_api, 'charge_api_units', return_value=True) as charge:
            self.get('api_v1_uploads', data={'rules': str(self.used.pk)})
        charge.assert_called_once_with(mock.ANY, llm_api.RULE_FILTER_EXTRA_UNITS)
