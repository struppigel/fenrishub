"""Log search by the rules that decide a log (the `rules` filter): read from
the hits stored with the analyses of each rule's own rule set, so the logs
found are the ones the rule's count on the rules page says."""

import io
import zipfile

from django.core.cache import cache
from django.test import SimpleTestCase, TestCase
from django.urls import reverse

from ..analyzer import ANALYSIS_PAYLOAD_FORMAT
from ..fact_service import unanalyzed_filter
from ..models import UploadedLogAnalysis, UserProfile
from ..upload_utils import store_cached_analysis
from ..views.log_search import _search_cache_key
from .factories import make_rule, make_uploaded_log, make_user

CONTENT = 'Scan result of Farbar Recovery Scan Tool\n\nC:\\good.exe\nC:\\evil.exe\nC:\\evil2.exe'


def _payload(decided):
    """A payload of CONTENT's lines, `decided` mapping line text to the rule ids deciding it."""
    lines = [line for line in CONTENT.split('\n') if line.strip()]
    return {
        'format': ANALYSIS_PAYLOAD_FORMAT, 'summary': {}, 'warnings': [],
        'lines': [{'line': line, 'rule_ids': list(decided.get(line, []))} for line in lines],
    }


class LogRuleSearchTests(TestCase):
    def setUp(self):
        cache.clear()
        self.owner = make_user('owner')
        UserProfile.objects.create(user=self.owner, rule_set_mode='shared')
        self.viewer = make_user('viewer')
        UserProfile.objects.create(user=self.viewer, rule_set_mode='private')
        self.rule = make_rule('C:\\evil.exe', owner=self.owner)
        self.other_rule = make_rule('C:\\evil2.exe', owner=self.owner)
        self.client.force_login(self.viewer)

    def log(self, upload_id, decided=None, key='shared', content=CONTENT):
        log = make_uploaded_log(upload_id, content=content, log_type='FRST', original_filename=f'{upload_id}.txt')
        if decided is not None:
            store_cached_analysis(log, key, _payload(decided))
        return log

    def search(self, **params):
        return self.client.get(reverse('log_search'), params)

    def found(self, response):
        return [result['log'].upload_id for result in response.context['results']]

    def test_reads_the_rules_own_set_for_a_private_viewer(self):
        self.log('decided', {'C:\\evil.exe': [self.rule.pk]})
        self.log('not-decided', {})
        # The viewer's own analysis credits the rule too: it is not the rule's set.
        self.log('private-only', {'C:\\evil.exe': [self.rule.pk]}, key=f'private:{self.viewer.pk}')
        response = self.search(rules=self.rule.pk)
        self.assertEqual(self.found(response), ['decided'])
        self.assertEqual([rule.pk for rule in response.context['selected_rules']], [self.rule.pk])

    def test_preview_is_the_first_decided_line(self):
        self.log('decided', {'C:\\evil.exe': [self.rule.pk], 'C:\\evil2.exe': [self.rule.pk]})
        [result] = self.search(rules=self.rule.pk).context['results']
        self.assertEqual(
            (result['line_number'], result['before'] + result['hit'] + result['after']), (4, 'C:\\evil.exe'),
        )

    def test_a_log_analyzed_as_another_type_is_unanalyzed(self):
        # Rules are scoped by log type: an analysis made as another type is stale.
        log = self.log('decided', {'C:\\evil.exe': [self.rule.pk]})
        row = UploadedLogAnalysis.objects.get(upload=log)
        row.payload = {**row.payload, 'log_type': 'Addition'}
        row.save()
        response = self.search(rules=self.rule.pk)
        self.assertEqual(response.context['results'], [])
        self.assertEqual(response.context['tag_unanalyzed_count'], 1)

    def test_every_rule_must_decide(self):
        self.log('both', {'C:\\evil.exe': [self.rule.pk], 'C:\\evil2.exe': [self.other_rule.pk]})
        self.log('one', {'C:\\evil.exe': [self.rule.pk]})
        self.assertEqual(self.found(self.search(rules=[self.rule.pk, self.other_rule.pk])), ['both'])

    def test_combines_with_a_query(self):
        self.log('decided', {'C:\\evil.exe': [self.rule.pk]})
        self.log('decided-other-text', {'C:\\evil.exe': [self.rule.pk]}, content=CONTENT.replace('good', 'fine'))
        self.assertEqual(self.found(self.search(rules=self.rule.pk, q='good.exe')), ['decided'])

    def test_unanalyzed_note_names_rules(self):
        self.log('decided', {'C:\\evil.exe': [self.rule.pk]})
        self.log('never-analyzed')
        response = self.search(rules=self.rule.pk)
        self.assertEqual(response.context['tag_unanalyzed_count'], 1)
        self.assertContains(response, 'not searched for rules')

    def test_no_results_sentence(self):
        response = self.search(rules=self.rule.pk)
        self.assertContains(response, f'were decided by rule #{self.rule.pk}')

    def test_unknown_rules_are_ignored(self):
        response = self.search(rules=['999999', 'x'])
        self.assertEqual(response.context['selected_rules'], [])
        self.assertEqual(response.context['results'], [])

    def test_restricted_helper_cannot_filter_by_another_owners_rule(self):
        UserProfile.objects.filter(user=self.viewer).update(force_private_rule_set=True)
        self.log('decided', {'C:\\evil.exe': [self.rule.pk]})
        response = self.search(rules=self.rule.pk)
        self.assertEqual(response.context['selected_rules'], [])
        self.assertEqual(response.context['results'], [])

    def test_download_respects_rules(self):
        self.log('decided', {'C:\\evil.exe': [self.rule.pk]})
        self.log('not-decided', {})
        response = self.client.get(reverse('log_search_download'), {'rules': self.rule.pk})
        self.assertEqual(response.status_code, 200)
        names = zipfile.ZipFile(io.BytesIO(response.content)).namelist()
        self.assertEqual(names, ['decided.txt'])


class RuleFilterHelperTests(SimpleTestCase):
    def test_cache_key_changes_with_rules(self):
        self.assertNotEqual(
            _search_cache_key('', False, False, '', 10, rule_ids=[1]),
            _search_cache_key('', False, False, '', 10, rule_ids=[2]),
        )
        self.assertNotEqual(
            _search_cache_key('', False, False, '', 10, fact_ids=[1]),
            _search_cache_key('', False, False, '', 10, rule_ids=[1]),
        )

    def test_unanalyzed_filter(self):
        self.assertEqual(unanalyzed_filter([], []), 'tags')
        self.assertEqual(unanalyzed_filter([1], []), 'tags')
        self.assertEqual(unanalyzed_filter([], [1]), 'facts')
        self.assertEqual(unanalyzed_filter([1], [1]), 'tags or facts')
        self.assertEqual(unanalyzed_filter([], [], [1]), 'rules')
        self.assertEqual(unanalyzed_filter([1], [1], [1]), 'tags or facts or rules')
