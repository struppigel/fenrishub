"""Implied tags (RuleTag.implied_tags): wherever a tag is found, the tags it
implies - transitively - are found too. Resolved when tags are read, so
nothing stored with rules or analyses changes."""

import json
from datetime import timedelta

from django.core.cache import cache
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from ..analyzer import analyze_log_text, invalidate_rule_buckets_cache
from ..models import (
    ClassificationRule, Fact, FactTagSource, RuleTag, TagCategory, UploadedLogFileHash, UploadedLogStat,
)
from ..rule_sets import SHARED_RULE_SET_KEY
from ..tagging import (
    attach_rule_tags, attach_tags_to_matches, first_tagged_line, found_tags_by_upload, implying_tags,
    save_tag, tag_implications, with_implied,
)
from .factories import make_rule, make_uploaded_log, make_user
from .test_centralbox_tags import store
from .test_log_highlighting import MALWAREBYTES
from .test_log_tag_search import TagSearchSetupMixin, _line, _payload


class ImplicationClosureTests(TestCase):
    def setUp(self):
        self.emotet = RuleTag.objects.create(name='Emotet')
        self.banker = RuleTag.objects.create(name='banker')
        self.trojan = RuleTag.objects.create(name='trojan')

    def test_chains_and_never_includes_itself(self):
        self.emotet.implied_tags.add(self.banker)
        self.banker.implied_tags.add(self.trojan)
        implications = tag_implications()
        self.assertEqual(implications[self.emotet.pk], {self.banker.pk, self.trojan.pk})
        self.assertEqual(implications[self.banker.pk], {self.trojan.pk})
        self.assertNotIn(self.trojan.pk, implications)
        self.assertEqual(with_implied({self.emotet.pk}, implications), {self.emotet.pk, self.banker.pk, self.trojan.pk})
        self.assertEqual(
            implying_tags([self.trojan.pk], implications)[self.trojan.pk],
            {self.trojan.pk, self.banker.pk, self.emotet.pk},
        )

    def test_a_cycle_ends(self):
        self.emotet.implied_tags.add(self.banker)
        self.banker.implied_tags.add(self.emotet)
        implications = tag_implications()
        self.assertEqual(implications[self.emotet.pk], {self.banker.pk})
        self.assertEqual(implications[self.banker.pk], {self.emotet.pk})

    def test_implication_is_one_way(self):
        self.emotet.implied_tags.add(self.banker)
        self.assertFalse(self.banker.implied_tags.exists())
        self.assertEqual(list(self.banker.implied_by.all()), [self.emotet])


class SaveImpliedTagsTests(TestCase):
    def setUp(self):
        self.user = make_user()
        self.banker = RuleTag.objects.create(name='banker')
        self.trojan = RuleTag.objects.create(name='trojan')

    def test_create_set_keep_and_clear(self):
        tag, error = save_tag(self.user, None, {'name': 'Emotet', 'implied_tag_ids': [self.banker.pk, self.banker.pk]})
        self.assertIsNone(error)
        self.assertEqual(list(tag.implied_tags.all()), [self.banker])

        tag, error = save_tag(self.user, tag, {'description': 'loader'})
        self.assertIsNone(error)
        self.assertEqual(list(tag.implied_tags.all()), [self.banker])

        save_tag(self.user, tag, {'implied_tag_ids': [self.trojan.pk]})
        self.assertEqual(list(tag.implied_tags.all()), [self.trojan])
        save_tag(self.user, tag, {'implied_tag_ids': []})
        self.assertFalse(tag.implied_tags.exists())

    def test_refuses_itself_unknown_ids_and_non_integers(self):
        _tag, error = save_tag(self.user, self.banker, {'implied_tag_ids': [self.banker.pk]})
        self.assertIn('cannot imply itself', error)
        _tag, error = save_tag(self.user, self.banker, {'implied_tag_ids': [999999]})
        self.assertIn('not found', error)
        _tag, error = save_tag(self.user, self.banker, {'implied_tag_ids': ['1']})
        self.assertIn('integers', error)
        _tag, error = save_tag(self.user, self.banker, {'implied_tag_ids': [True]})
        self.assertIn('integers', error)
        self.assertFalse(self.banker.implied_tags.exists())

    def test_editor_save_api_and_editor_page(self):
        self.client.force_login(self.user)
        response = self.client.post(
            reverse('rule_tag_save_api'),
            json.dumps({'name': 'Emotet', 'implied_tag_ids': [self.banker.pk]}),
            content_type='application/json',
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()['tag']['implied_tag_ids'], [self.banker.pk])
        tag = RuleTag.objects.get(name='Emotet')

        page = self.client.get(reverse('rule_tag_edit', args=[tag.pk]))
        self.assertEqual([item['id'] for item in page.context['implied_tags_json']], [self.banker.pk])
        listing = self.client.get(reverse('rule_tags'))
        self.assertContains(listing, 'tag-row-implied')


class ImpliedTagsInLogsTests(TagSearchSetupMixin, TestCase):
    def setUp(self):
        super().setUp()
        self.crypto = RuleTag.objects.create(name='cryptojacker')
        self.malware = RuleTag.objects.create(name='malware')
        self.miner.implied_tags.add(self.crypto)
        self.crypto.implied_tags.add(self.malware)

    def test_line_warning_and_log_tags_carry_implied_tags(self):
        self.low_memory.implied_tags.add(self.malware)
        payload = _payload(
            lines=[_line('C:\\miner.exe', [self.miner_rule.pk]), _line('C:\\clean.exe')],
            warnings=[{'code': 'low_memory', 'rule_ids': []}],
        )
        attach_rule_tags(payload, line_hits={})
        self.assertEqual(payload['lines'][0]['tag_ids'], sorted([self.miner.pk, self.crypto.pk, self.malware.pk]))
        self.assertEqual(payload['lines'][1]['tag_ids'], [])
        self.assertEqual(payload['warnings'][0]['tag_ids'], sorted([self.low_memory.pk, self.malware.pk]))
        counts = {entry['name']: entry['line_count'] for entry in payload['rule_tags']}
        self.assertEqual(counts['cryptojacker'], 1)
        self.assertEqual(counts['malware'], 1)

    def test_line_tag_source_implies_too(self):
        payload = _payload(lines=[_line('C:\\anything.exe')])
        attach_rule_tags(payload, line_hits={self.miner.pk: [0]})
        self.assertIn(self.malware.pk, payload['lines'][0]['tag_ids'])

    def test_listing_and_search_find_an_implied_only_tag(self):
        log = self._log('miner-line')
        self._cache(log, _payload(lines=[_line('C:\\miner.exe', [self.miner_rule.pk])]))
        other = self._log('adware-line')
        self._cache(other, _payload(lines=[_line('C:\\adware.exe', [self.adware_rule.pk])]))

        names = [tag['name'] for tag in found_tags_by_upload([log.pk], SHARED_RULE_SET_KEY)[log.pk]]
        self.assertEqual(names, ['cryptojacker', 'malware', 'miner'])
        self.assertEqual(self._search([self.malware.pk]), ([log.pk], 0))
        self.assertEqual(self._search([self.malware.pk, self.adware.pk]), ([], 0))

        self.adware.implied_tags.add(self.malware)
        found, _missed = self._search([self.malware.pk])
        self.assertEqual(set(found), {log.pk, other.pk})

    def test_search_through_an_implying_builtin_warning(self):
        self.low_memory.implied_tags.add(self.malware)
        log = self._log('low-mem')
        self._cache(log, _payload(warnings=[{'code': 'low_memory', 'rule_ids': []}]))
        self.assertEqual(self._search([self.malware.pk]), ([log.pk], 0))

    def test_first_tagged_line_follows_implying_tags(self):
        payload = _payload(lines=[_line('C:\\clean.exe'), _line('C:\\miner.exe', [self.miner_rule.pk])])
        self.assertEqual(first_tagged_line(payload, [self.malware.pk]), 'C:\\miner.exe')

    def test_inspector_marks_implied_tags(self):
        matches = [{'id': self.miner_rule.pk}]
        attach_tags_to_matches(matches)
        self.assertEqual(
            [(tag['name'], tag.get('implied_by')) for tag in matches[0]['tags']],
            [('miner', None), ('cryptojacker', 'miner'), ('malware', 'miner')],
        )


class ImpliedCentralboxTagTests(TestCase):
    def setUp(self):
        cache.clear()
        self.upload = make_uploaded_log('mb-log', log_type='Malwarebytes', content=MALWAREBYTES, forum_username='nobody')
        UploadedLogFileHash.rebuild_for(self.upload)
        category = TagCategory.objects.create(name='family test', priority=7)
        self.asyncrat = RuleTag.objects.create(
            name='AsyncRAT', match_pattern='asyncrat', match_centralbox=True, category=category,
        )
        self.rat = RuleTag.objects.create(name='RAT', category=category)
        self.asyncrat.implied_tags.add(self.rat)
        store()

    def test_hash_log_carries_and_is_searched_by_the_implied_tag(self):
        from ..tagging import logs_with_tags
        from ..models import UploadedLog

        names = [tag['name'] for tag in found_tags_by_upload([self.upload.pk], SHARED_RULE_SET_KEY)[self.upload.pk]]
        self.assertEqual(names, ['AsyncRAT', 'RAT'])
        found, _missed = logs_with_tags([self.rat.pk], SHARED_RULE_SET_KEY, UploadedLog.objects.all())
        self.assertEqual(found, [self.upload.pk])


class ImpliedTagStatsAndRulesTests(TestCase):
    def setUp(self):
        self.user = make_user()
        self.client.force_login(self.user)
        self.rule = make_rule('C:\\emotet.exe', owner=self.user)
        self.emotet = RuleTag.objects.create(name='Emotet')
        self.banker = RuleTag.objects.create(name='banker')
        self.rule.tags.add(self.emotet)
        self.emotet.implied_tags.add(self.banker)

    def test_stats_count_the_implied_tag(self):
        UploadedLogStat.objects.create(
            source_id=10001, log_type='FRST', created_at=timezone.now() - timedelta(hours=1),
            total_line_count=10, rule_ids=[self.rule.pk], warning_codes=[],
        )
        response = self.client.get(reverse('statistics'), {'tag_category': ''})
        rows = {row['name']: row['count'] for row in response.context['tag_stats']}
        self.assertEqual(rows, {'Emotet': 1, 'banker': 1})

    def test_rules_list_filter_includes_rules_of_implying_tags_once(self):
        both = make_rule('C:\\both.exe', owner=self.user)
        both.tags.add(self.emotet, self.banker)
        make_rule('C:\\other.exe', owner=self.user)
        response = self.client.get(reverse('rules'), {'filter': 'all', 'tags': self.banker.pk})
        self.assertEqual(sorted(rule.pk for rule in response.context['page_obj']), sorted([self.rule.pk, both.pk]))


class ImpliedTagFactMixin:
    LOG = "first line\nevil.exe started\nlast line"

    def setUp(self):
        cache.clear()
        invalidate_rule_buckets_cache()
        self.user = make_user()
        self.fact = Fact.objects.create(name='banker present')
        self.emotet = RuleTag.objects.create(name='Emotet')
        self.banker = RuleTag.objects.create(name='banker')
        rule = ClassificationRule.objects.create(
            owner=self.user, status=ClassificationRule.STATUS_MALWARE,
            match_type=ClassificationRule.MATCH_SUBSTRING, source_text='evil.exe',
        )
        rule.tags.add(self.emotet, self.banker)
        FactTagSource.objects.create(fact=self.fact, tag=self.banker)

    def _fact_lines(self):
        found = {item['id']: item for item in analyze_log_text(self.LOG).get('facts', [])}
        return found.get(self.fact.pk, {}).get('line_indexes')


class ImpliedTagFactSourceTests(ImpliedTagFactMixin, TestCase):
    def test_fact_counts_rules_of_an_implying_tag_once(self):
        self.assertEqual(self._fact_lines(), [1])
        # Only Emotet on the rule now: the fact still counts it through the implication.
        ClassificationRule.objects.get(source_text='evil.exe').tags.remove(self.banker)
        invalidate_rule_buckets_cache()
        self.assertIsNone(self._fact_lines())
        save_tag(self.user, self.emotet, {'implied_tag_ids': [self.banker.pk]})
        self.assertEqual(self._fact_lines(), [1])
        save_tag(self.user, self.emotet, {'implied_tag_ids': []})
        self.assertIsNone(self._fact_lines())


from .test_llm_api_write import ApiWriteBase  # noqa: E402


class ImpliedTagApiTests(ApiWriteBase):
    def test_create_update_and_read_implied_tags(self):
        banker = RuleTag.objects.create(name='banker')
        response = self.post('api_v1_tag_create', body={'name': 'Emotet', 'implied_tag_ids': [banker.pk]})
        self.assertEqual(response.status_code, 201)
        self.assertEqual(response.json()['implied_tag_ids'], [banker.pk])
        tag_id = response.json()['tag_id']

        response = self.post('api_v1_tag_update', tag_id, body={'implied_tag_ids': [tag_id]})
        self.assertEqual(response.status_code, 400)
        response = self.post('api_v1_tag_update', tag_id, body={'implied_tag_ids': []})
        self.assertEqual(response.json()['implied_tag_ids'], [])


class ImpliedTagReviewFixTests(ImpliedTagFactMixin, TestCase):
    """Fact buckets follow rule tag changes through implications; the token
    API's rule filter and the tag list know about implying tags."""

    def setUp(self):
        super().setUp()
        self.rule = ClassificationRule.objects.get(source_text='evil.exe')
        self.rule.tags.remove(self.banker)
        self.emotet.implied_tags.add(self.banker)
        invalidate_rule_buckets_cache()

    def test_applying_an_implying_tag_drops_the_fact_buckets(self):
        from ..tagging import apply_tag

        self.assertEqual(self._fact_lines(), [1])
        apply_tag(self.emotet, [], [self.rule.pk])
        self.assertIsNone(self._fact_lines())
        apply_tag(self.emotet, [self.rule.pk], [])
        self.assertEqual(self._fact_lines(), [1])

    def test_deleting_an_implying_tag_drops_the_fact_buckets(self):
        from ..tagging import delete_tag

        self.assertEqual(self._fact_lines(), [1])
        delete_tag(self.emotet)
        self.assertIsNone(self._fact_lines())

    def test_tag_list_counts_implying_tags(self):
        self.client.force_login(self.user)
        response = self.client.get(reverse('rule_tags'), {'usage': 'no_rules'})
        names = [tag.name for tag in response.context['tags']]
        self.assertNotIn('banker', names)
        response = self.client.get(reverse('rule_tags'), {'q': 'banker'})
        self.assertContains(response, 'implied by 1 tag')


class ImpliedTagApiRuleFilterTests(ApiWriteBase):
    def test_rules_filter_includes_rules_of_implying_tags(self):
        emotet = RuleTag.objects.create(name='Emotet')
        banker = RuleTag.objects.create(name='banker')
        emotet.implied_tags.add(banker)
        rule = make_rule('C:\emotet.exe', owner=self.admin)
        rule.tags.add(emotet, banker)
        make_rule('C:\other.exe', owner=self.admin)
        response = self.get('api_v1_rules', data={'tag': 'banker'})
        self.assertEqual(response.status_code, 200)
        self.assertEqual([row['rule_id'] for row in response.json()['rules']], [rule.pk])
