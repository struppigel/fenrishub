"""The facts stored with analyses through the token API (version 8): the
`facts` filter of the upload list, search and get_analysis, and the
fact_ids / facts line fields. Additive: requests without them are unchanged."""

from ..analyzer import analyze_log_text
from ..models import Fact
from ..rule_sets import resolve_user_rule_set_key
from ..upload_utils import store_cached_analysis
from ..views.api_auth import API_VERSION_HEADER
from .factories import make_uploaded_log
from .test_llm_api_facts import TARGET, WITH_NVIDIA, FactApiBase


class FactSearchApiBase(FactApiBase):
    def stored(self, upload_id, content, analyze=True):
        log = make_uploaded_log(upload_id, content=content, log_type='FRST&Addition')
        if analyze:
            key = resolve_user_rule_set_key(self.helper)
            store_cached_analysis(log, key, analyze_log_text(content, key, log.log_type))
        return log


class AnalysisFactFieldTests(FactSearchApiBase):
    def test_version_8(self):
        make_uploaded_log('amber-falcon', content=WITH_NVIDIA, log_type='FRST&Addition')
        response = self.get('api_v1_upload_analysis', 'amber-falcon')
        self.assertGreaterEqual(int(response[API_VERSION_HEADER]), 8)

    def test_lines_carry_their_facts(self):
        make_uploaded_log('amber-falcon', content=WITH_NVIDIA, log_type='FRST&Addition')
        body = self.get('api_v1_upload_analysis', 'amber-falcon', data={'fields': 'n,fact_ids,facts'}).json()
        self.assertEqual(body['untrusted_lines'], [
            {'n': 1, 'fact_ids': [self.fact.pk], 'facts': ['nvidia installed']},
            {'n': 3, 'fact_ids': [], 'facts': []},
        ])

    def test_facts_filter_keeps_the_lines_a_fact_was_found_on(self):
        make_uploaded_log('amber-falcon', content=WITH_NVIDIA, log_type='FRST&Addition')
        for value in ('NVIDIA INSTALLED', str(self.fact.pk)):
            body = self.get('api_v1_upload_analysis', 'amber-falcon', data={'facts': value, 'fields': 'n'}).json()
            self.assertEqual((body['matching_line_count'], body['untrusted_lines']), (1, [{'n': 1}]))

    def test_facts_filter_combines_with_statuses(self):
        make_uploaded_log('amber-falcon', content=WITH_NVIDIA, log_type='FRST&Addition')
        body = self.get('api_v1_upload_analysis', 'amber-falcon', data={'facts': 'nvidia installed', 'status': 'B'}).json()
        self.assertEqual(body['matching_line_count'], 0)

    def test_unknown_fact_is_an_error(self):
        make_uploaded_log('amber-falcon', content=WITH_NVIDIA, log_type='FRST&Addition')
        response = self.get('api_v1_upload_analysis', 'amber-falcon', data={'facts': 'nope'})
        self.assertEqual(response.status_code, 400)
        self.assertIn('Unknown fact(s): nope', response.json()['error'])


class UploadListFactFilterTests(FactSearchApiBase):
    def test_lists_the_logs_with_the_fact(self):
        self.stored('with-nvidia', WITH_NVIDIA)
        self.stored('without-nvidia', TARGET)
        self.stored('never-analyzed', WITH_NVIDIA, analyze=False)
        for value in ('nvidia installed', str(self.fact.pk)):
            body = self.get('api_v1_uploads', data={'facts': value}).json()
            self.assertEqual([upload['upload_id'] for upload in body['uploads']], ['with-nvidia'])
            self.assertEqual(body['uploads'][0]['facts_found'], [
                {'fact_id': self.fact.pk, 'name': 'nvidia installed', 'line_count': 1, 'whole_log': False},
            ])
            self.assertEqual(body['fact_unanalyzed_count'], 1)

    def test_without_facts_nothing_changes(self):
        self.stored('with-nvidia', WITH_NVIDIA)
        body = self.get('api_v1_uploads').json()
        self.assertNotIn('fact_unanalyzed_count', body)
        self.assertNotIn('facts_found', body['uploads'][0])

    def test_unknown_fact_is_an_error(self):
        response = self.get('api_v1_uploads', data={'facts': 'nope'})
        self.assertEqual(response.status_code, 400)


class SearchFactFilterTests(FactSearchApiBase):
    def test_facts_alone_pick_the_logs_and_lines(self):
        self.stored('with-nvidia', WITH_NVIDIA)
        self.stored('without-nvidia', TARGET)
        body = self.get('api_v1_search', data={'facts': 'nvidia installed', 'lines_per_log': 5}).json()
        [match] = body['matches']
        self.assertEqual(match['upload_id'], 'with-nvidia')
        self.assertEqual([hit['line_number'] for hit in match['hits']], [1])
        self.assertEqual(match['hit_count'], 1)
        self.assertEqual(body['fact_unanalyzed_count'], 0)

    def test_facts_narrow_a_text_search(self):
        self.stored('with-nvidia', WITH_NVIDIA)
        self.stored('without-nvidia', TARGET)
        body = self.get('api_v1_search', data={'q': 'upd.exe', 'facts': str(self.fact.pk)}).json()
        [match] = body['matches']
        self.assertEqual((match['upload_id'], match['first_hit']['line_number']), ('with-nvidia', 3))

    def test_verdict_hits_carry_their_facts(self):
        self.stored('with-nvidia', WITH_NVIDIA)
        body = self.get('api_v1_search', data={
            'q': 'NVIDIA', 'with_verdicts': '1', 'lines_per_log': 5,
        }).json()
        [match] = body['matches']
        self.assertEqual([hit['facts'] for hit in match['hits']], [['nvidia installed']])

    def test_facts_deleted_since_the_analysis_are_left_out_of_hits(self):
        self.stored('with-nvidia', WITH_NVIDIA)
        Fact.objects.filter(pk=self.fact.pk).delete()
        body = self.get('api_v1_search', data={'q': 'NVIDIA', 'with_verdicts': '1'}).json()
        self.assertEqual(body['matches'][0]['hits'][0]['facts'], [])

    def test_verdicts_come_from_an_analysis_that_records_its_log_type(self):
        # Regression: the search looked the analysis up for a log of type
        # 'Unknown', so an analysis made as FRST&Addition was never found.
        self.stored('with-nvidia', WITH_NVIDIA)
        body = self.get('api_v1_search', data={'q': 'upd.exe', 'with_verdicts': '1'}).json()
        [match] = body['matches']
        self.assertEqual(match['verdicts_from'], 'shared')
        self.assertEqual(match['hits'][0]['status'], '?')

    def test_unknown_fact_is_an_error(self):
        response = self.get('api_v1_search', data={'facts': 'nope'})
        self.assertEqual(response.status_code, 400)
        self.assertIn('Unknown fact(s): nope', response.json()['error'])
