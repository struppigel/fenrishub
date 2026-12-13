"""Finding logs by the facts stored with their analyses: the query helpers
(fact_service), the log search page and the uploads list. Cached analyses
are written by hand with chosen facts, so the analyzer never runs."""

import io
import zipfile

from django.contrib.auth.models import User
from django.core.cache import cache
from django.test import TestCase
from django.urls import reverse

from ..analyzer import ANALYSIS_PAYLOAD_FORMAT
from ..fact_service import facts_found_by_upload, logs_with_facts, parse_fact_ids
from ..models import Fact, RuleTag, UploadedLog, UploadedLogAnalysis, UserProfile
from .factories import make_rule

CONTENT = 'Scan result of Farbar Recovery Scan Tool\n\nKaspersky Endpoint Security\nC:\\evil.exe'


def _payload(*facts):
    payload = {'format': ANALYSIS_PAYLOAD_FORMAT, 'lines': [], 'summary': {}, 'warnings': []}
    if facts:
        payload['facts'] = list(facts)
    return payload


def _fact(fact, line_indexes=(), line_nos=(), wholelog=False):
    return {'id': fact.pk, 'line_indexes': list(line_indexes), 'line_nos': list(line_nos), 'wholelog': wholelog}


class FactSearchSetupMixin:
    def setUp(self):
        cache.clear()
        self.user = User.objects.create_user(username='alice', password='pw')
        self.kaspersky = Fact.objects.create(name='Kaspersky installed')
        self.nvidia = Fact.objects.create(name='NVIDIA installed')

    def _log(self, upload_id, content=CONTENT, **kwargs):
        defaults = {
            'forum_username': 'forum_user', 'original_filename': f'{upload_id}.txt',
            'recipient_user': self.user, 'log_type': 'FRST',
        }
        defaults.update(kwargs)
        return UploadedLog.objects.create(upload_id=upload_id, content=content, **defaults)

    def _cache(self, log, payload, rule_set_key='shared', **fields):
        fields.setdefault('source_content_hash', log.content_hash)
        return UploadedLogAnalysis.objects.create(upload=log, rule_set_key=rule_set_key, payload=payload, **fields)

    def _search(self, fact_ids, rule_set_key='shared', candidates=None):
        if candidates is None:
            candidates = UploadedLog.objects.all()
        return logs_with_facts(fact_ids, rule_set_key, candidates)


class LogsWithFactsTests(FactSearchSetupMixin, TestCase):
    def test_finds_logs_with_the_fact_on_a_line_or_the_whole_log(self):
        on_line = self._log('on-line')
        self._cache(on_line, _payload(_fact(self.kaspersky, [1], [3])))
        whole = self._log('whole')
        self._cache(whole, _payload(_fact(self.kaspersky, wholelog=True)))
        other = self._log('other')
        self._cache(other, _payload(_fact(self.nvidia, [0], [1])))
        self.assertEqual(self._search([self.kaspersky.pk]), ([whole.pk, on_line.pk], 0))  # newest first

    def test_every_fact_is_required(self):
        both = self._log('both')
        self._cache(both, _payload(_fact(self.kaspersky, [1], [3]), _fact(self.nvidia, [2], [4])))
        one = self._log('one')
        self._cache(one, _payload(_fact(self.kaspersky, [1, 2], [3, 4])))
        self.assertEqual(self._search([self.kaspersky.pk, self.nvidia.pk])[0], [both.pk])

    def test_stale_or_old_analyses_are_not_read_and_are_counted(self):
        stale = self._log('stale')
        self._cache(stale, _payload(_fact(self.kaspersky, [1], [3])), source_content_hash='0' * 32)
        old = self._log('old-format')
        analysis = self._cache(old, _payload(_fact(self.kaspersky, [1], [3])))
        UploadedLogAnalysis.objects.filter(pk=analysis.pk).update(
            tag_summary={'format': ANALYSIS_PAYLOAD_FORMAT - 1, 'rule_ids': [], 'codes': []},
        )
        self._log('never-analyzed')
        self._log('fixlog', log_type='Fixlog')
        self.assertEqual(self._search([self.kaspersky.pk]), ([], 3))

    def test_private_analysis_wins_and_shared_is_the_fallback(self):
        both = self._log('both')
        self._cache(both, _payload(_fact(self.kaspersky, [1], [3])), rule_set_key='shared')
        self._cache(both, _payload(), rule_set_key='private:7')
        shared_only = self._log('shared-only')
        self._cache(shared_only, _payload(_fact(self.kaspersky, [1], [3])), rule_set_key='shared')
        self.assertEqual(self._search([self.kaspersky.pk], 'private:7'), ([shared_only.pk], 0))

    def test_restricted_helper_reads_only_their_own_analyses(self):
        UserProfile.objects.create(user=self.user, rule_set_mode='private', force_private_rule_set=True)
        key = f'private:{self.user.pk}'
        shared_only = self._log('shared-only')
        self._cache(shared_only, _payload(_fact(self.kaspersky, [1], [3])))
        own = self._log('own')
        self._cache(own, _payload(_fact(self.kaspersky, [1], [3])), rule_set_key=key)
        self.assertEqual(self._search([self.kaspersky.pk], key), ([own.pk], 1))

    def test_keeps_the_candidates_order(self):
        logs = [self._log(name) for name in ('first', 'second', 'third')]
        for log in logs:
            self._cache(log, _payload(_fact(self.kaspersky, [1], [3])))
        candidates = UploadedLog.objects.order_by('-upload_id')
        self.assertEqual(self._search([self.kaspersky.pk], candidates=candidates)[0], [
            logs[2].pk, logs[1].pk, logs[0].pk,
        ])

    def test_no_facts_asked_keeps_every_candidate(self):
        log = self._log('any')
        self.assertEqual(self._search([]), ([log.pk], 0))

    def test_parse_fact_ids(self):
        self.assertEqual(
            parse_fact_ids([str(self.nvidia.pk), 'x', '9999', self.kaspersky.pk, str(self.nvidia.pk)]),
            [self.nvidia.pk, self.kaspersky.pk],
        )


class StoredFactListingTests(FactSearchSetupMixin, TestCase):
    def test_facts_found_by_upload(self):
        log = self._log('found')
        self._cache(log, _payload(
            _fact(self.nvidia, [3, 1], [5, 3], wholelog=True), _fact(self.kaspersky, wholelog=True),
        ))
        empty = self._log('empty')
        self.assertEqual(facts_found_by_upload([log.pk, empty.pk], 'shared'), {
            log.pk: [
                {'id': self.kaspersky.pk, 'name': 'Kaspersky installed', 'line_count': 0,
                 'line_indexes': [], 'line_nos': [], 'wholelog': True},
                {'id': self.nvidia.pk, 'name': 'NVIDIA installed', 'line_count': 2,
                 'line_indexes': [1, 3], 'line_nos': [3, 5], 'wholelog': True},
            ],
            empty.pk: [],
        })
        self.assertEqual(
            [item['id'] for item in facts_found_by_upload([log.pk], 'shared', [self.nvidia.pk])[log.pk]],
            [self.nvidia.pk],
        )

    def test_preview_line_is_the_first_line_of_a_searched_fact(self):
        from ..views.log_search import _first_fact_hit

        log = self._log('lines')
        self._cache(log, _payload(_fact(self.nvidia, [1], [3]), _fact(self.kaspersky, [2], [4], wholelog=True)))
        found = facts_found_by_upload([log.pk], 'shared')[log.pk]
        self.assertEqual(_first_fact_hit(log.content, found, [self.kaspersky.pk])[0], 4)
        self.assertEqual(_first_fact_hit(log.content, found, [self.kaspersky.pk, self.nvidia.pk])[0], 3)
        whole_only = self._log('whole-only')
        self._cache(whole_only, _payload(_fact(self.kaspersky, wholelog=True)))
        found = facts_found_by_upload([whole_only.pk], 'shared')[whole_only.pk]
        self.assertIsNone(_first_fact_hit(whole_only.content, found, [self.kaspersky.pk]))


class LogSearchFactFilterTests(FactSearchSetupMixin, TestCase):
    def setUp(self):
        super().setUp()
        self.client.login(username='alice', password='pw')

    def test_fact_only_search_previews_the_first_fact_line(self):
        log = self._log('with-fact')
        self._cache(log, _payload(_fact(self.kaspersky, [1, 2], [3, 4])))
        other = self._log('without-fact', content=CONTENT + 'x')
        self._cache(other, _payload(_fact(self.nvidia, [1], [3])))

        response = self.client.get(reverse('log_search'), {'facts': [self.kaspersky.pk]})

        results = response.context['results']
        self.assertEqual([result['log'].upload_id for result in results], ['with-fact'])
        self.assertEqual(results[0]['line_number'], 3)
        self.assertEqual(results[0]['after'], 'Kaspersky Endpoint Security')
        # The result cards list no facts (removed from every log summary).
        self.assertNotIn('facts', results[0])
        self.assertNotContains(response, 'facts: <span')

    def test_text_tags_and_facts_combine(self):
        rule = make_rule('C:\\evil.exe')
        tag = RuleTag.objects.create(name='evil')
        rule.tags.add(tag)
        line = {'line': 'C:\\evil.exe', 'dominant_status': 'B', 'rule_ids': [rule.pk]}
        all_three = self._log('all-three')
        self._cache(all_three, {**_payload(_fact(self.kaspersky, [1], [3])), 'lines': [line]})
        no_fact = self._log('no-fact', content=CONTENT + ' ')
        self._cache(no_fact, {**_payload(), 'lines': [line]})
        no_tag = self._log('no-tag', content=CONTENT + '  ')
        self._cache(no_tag, _payload(_fact(self.kaspersky, [1], [3])))

        response = self.client.get(reverse('log_search'), {
            'q': 'evil', 'tags': [tag.pk], 'facts': [self.kaspersky.pk],
        })

        results = response.context['results']
        self.assertEqual([result['log'].upload_id for result in results], ['all-three'])
        self.assertEqual(results[0]['hit'], 'evil')

    def test_unknown_fact_ids_are_ignored(self):
        response = self.client.get(reverse('log_search'), {'facts': ['9999', 'x']})
        self.assertEqual(response.context['selected_facts'], [])
        self.assertContains(response, 'pick a fact to find logs')

    def test_no_results_names_the_fact(self):
        response = self.client.get(reverse('log_search'), {'facts': [self.nvidia.pk]})
        self.assertContains(response, 'have the fact NVIDIA installed')

    def test_no_results_joins_text_and_fact(self):
        response = self.client.get(reverse('log_search'), {'q': 'nowhere', 'facts': [self.nvidia.pk]})
        self.assertContains(response, 'contain "nowhere" and have the fact NVIDIA installed')

    def test_reports_logs_without_an_analysis(self):
        self._log('never-analyzed')
        response = self.client.get(reverse('log_search'), {'facts': [self.nvidia.pk]})
        self.assertEqual(response.context['tag_unanalyzed_count'], 1)
        self.assertContains(response, 'not searched for facts')

    def test_the_note_names_what_was_searched(self):
        tag = RuleTag.objects.create(name='evil')
        make_rule('C:\\evil.exe').tags.add(tag)
        self._log('never-analyzed')
        response = self.client.get(reverse('log_search'), {'tags': [tag.pk]})
        self.assertContains(response, 'not searched for tags - open')
        response = self.client.get(reverse('log_search'), {'tags': [tag.pk], 'facts': [self.nvidia.pk]})
        self.assertContains(response, 'not searched for tags or facts')

    def test_picker_lists_the_facts_and_keeps_the_choice(self):
        response = self.client.get(reverse('log_search'), {'facts': [self.nvidia.pk]})
        self.assertContains(response, f'<option value="{self.nvidia.pk}" selected>NVIDIA installed</option>', html=True)
        self.assertContains(response, f'<option value="{self.kaspersky.pk}">Kaspersky installed</option>', html=True)

    def test_more_facts_than_the_picker_shows_are_kept_on_resubmit(self):
        response = self.client.get(reverse('log_search'), {'facts': [self.nvidia.pk, self.kaspersky.pk]})
        self.assertContains(response, f'<option value="{self.nvidia.pk}" selected>NVIDIA installed</option>', html=True)
        self.assertContains(response, f'<input type="hidden" name="facts" value="{self.kaspersky.pk}">', html=True)

    def test_download_all_respects_facts(self):
        log = self._log('zip-me', content='fact body')
        self._cache(log, _payload(_fact(self.kaspersky, [0], [1])))
        other = self._log('leave-me', content='other body')
        self._cache(other, _payload())

        response = self.client.get(reverse('log_search_download'), {'facts': [self.kaspersky.pk]})

        self.assertEqual(response.status_code, 200)
        with zipfile.ZipFile(io.BytesIO(response.content)) as archive:
            contents = [archive.read(name).decode('utf-8') for name in archive.namelist()]
        self.assertEqual(contents, ['fact body'])


class UploadsListFactNameTests(FactSearchSetupMixin, TestCase):
    def setUp(self):
        super().setUp()
        self.client.login(username='alice', password='pw')

    def _listed(self, response):
        return sorted(log.upload_id for log in response.context['uploads'])

    def test_search_text_naming_a_fact_finds_its_logs_and_text_matches(self):
        with_fact = self._log('zzz')
        self._cache(with_fact, _payload(_fact(self.kaspersky, [1], [3])))
        named = self._log('named', original_filename='kaspersky installed.txt')
        self._cache(named, _payload())
        unrelated = self._log('unrelated')
        self._cache(unrelated, _payload())

        response = self.client.get(reverse('uploaded_logs'), {'q': 'KASPERSKY INSTALLED'})

        self.assertEqual(self._listed(response), ['named', 'zzz'])

    def test_a_tag_and_a_fact_of_the_same_name(self):
        rule = make_rule('C:\\evil.exe')
        tag = RuleTag.objects.create(name='Kaspersky installed')
        rule.tags.add(tag)
        tagged = self._log('tagged')
        self._cache(tagged, {**_payload(), 'lines': [{'line': 'C:\\evil.exe', 'rule_ids': [rule.pk]}]})
        with_fact = self._log('with-fact')
        self._cache(with_fact, _payload(_fact(self.kaspersky, wholelog=True)))

        response = self.client.get(reverse('uploaded_logs'), {'q': 'Kaspersky installed'})

        self.assertEqual(self._listed(response), ['tagged', 'with-fact'])
