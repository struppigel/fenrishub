"""The analyzer's rule pools: a bucket load fetches only the rules that changed."""
from unittest import mock, skipUnless

from django.contrib.auth.models import User
from django.db import connection
from django.test import TestCase
from django.utils import timezone

from .. import analyzer
from ..analyzer import _load_rule_buckets, _pooled_rules, analyze_log_text, invalidate_rule_buckets_cache
from ..models import ClassificationRule, UserProfile

LOG = '\n'.join([
    'plain exact line',
    'a line with needle inside',
    'R0 Demo; C:\\Windows\\demo.sys [1234 2024-01-01] (Demo Corp) <==== ATTENTION',
    'regex 12345 here',
])


def _rule(source_text, match_type=ClassificationRule.MATCH_EXACT, status=ClassificationRule.STATUS_MALWARE, **extra):
    return ClassificationRule.objects.create(source_text=source_text, match_type=match_type, status=status, **extra)


def _exact_texts(rule_set_key='shared'):
    return {rule.source_text for rule in _load_rule_buckets(rule_set_key)[ClassificationRule.MATCH_EXACT]}


class RulePoolTests(TestCase):
    def setUp(self):
        invalidate_rule_buckets_cache()
        analyzer._rule_pools.clear()
        self.addCleanup(analyzer._rule_pools.clear)
        self.rule = _rule('plain exact line')
        self.other = _rule('other exact line')

    def test_unchanged_rules_are_kept_and_a_new_one_is_fetched(self):
        before = {rule.pk: rule for rule in _pooled_rules('shared')}
        added = _rule('added exact line')
        after = {rule.pk: rule for rule in _pooled_rules('shared')}
        self.assertIs(after[self.rule.pk], before[self.rule.pk])
        self.assertIs(after[self.other.pk], before[self.other.pk])
        self.assertIn(added.pk, after)

    def test_a_save_elsewhere_is_seen_through_the_stamps(self):
        _exact_texts()
        # Another process's save: no signal reaches this one.
        ClassificationRule.objects.filter(pk=self.rule.pk).update(
            source_text='changed exact line', updated_at=timezone.now() + timezone.timedelta(seconds=1),
        )
        self.assertEqual(_exact_texts(), {'changed exact line', 'other exact line'})

    @skipUnless(connection.vendor == 'postgresql', 'the row version is PostgreSQL only')
    def test_a_bulk_update_that_keeps_updated_at_is_seen(self):
        _exact_texts()
        ClassificationRule.objects.filter(pk=self.rule.pk).update(source_text='bulk changed line')
        self.assertIn('bulk changed line', _exact_texts())
        # A second update of the same row in the same transaction.
        ClassificationRule.objects.filter(pk=self.rule.pk).update(source_text='bulk changed again')
        self.assertIn('bulk changed again', _exact_texts())

    def test_a_save_in_this_process_is_seen(self):
        _exact_texts()
        self.rule.source_text = 'saved exact line'
        self.rule.save(update_fields=['source_text'])  # updated_at left alone
        self.assertIn('saved exact line', _exact_texts())

    def test_deleted_and_disabled_rules_leave(self):
        _exact_texts()
        ClassificationRule.objects.filter(pk=self.other.pk).delete()
        ClassificationRule.objects.filter(pk=self.rule.pk).update(is_enabled=False)
        self.assertEqual(_exact_texts(), set())
        self.assertEqual(analyzer._rule_pools['shared'], {})

    def test_an_owner_leaving_the_shared_set_takes_their_rules(self):
        owner = User.objects.create_user(username='leaver', password='pw')
        UserProfile.objects.create(user=owner, rule_set_mode='shared')
        _rule('leaver exact line', owner=owner)
        self.assertIn('leaver exact line', _exact_texts())
        UserProfile.objects.filter(user=owner).update(rule_set_mode='private')
        self.assertNotIn('leaver exact line', _exact_texts())
        self.assertEqual(_exact_texts(f'private:{owner.pk}'), {'leaver exact line'})

    def test_an_owner_rename_reaches_the_analysis(self):
        owner = User.objects.create_user(username='before_rename', password='pw')
        _rule('renamed owner line', owner=owner)
        [pooled] = [rule for rule in _pooled_rules('shared') if rule.owner_id == owner.pk]
        self.assertEqual(pooled.owner.username, 'before_rename')
        User.objects.filter(pk=owner.pk).update(username='after_rename')
        [pooled] = [rule for rule in _pooled_rules('shared') if rule.owner_id == owner.pk]
        self.assertEqual(pooled.owner.username, 'after_rename')

    def test_buckets_from_the_pool_analyze_like_a_load_from_the_database(self):
        _rule('needle', ClassificationRule.MATCH_SUBSTRING, ClassificationRule.STATUS_PUP)
        _rule(r'regex \d+ here', ClassificationRule.MATCH_REGEX, ClassificationRule.STATUS_CLEAN)
        _rule('C:\\Windows\\demo.sys', ClassificationRule.MATCH_FILEPATH, ClassificationRule.STATUS_GRAYWARE)
        # Whole-log alerts are reported in load order: the lower pk has the lower priority.
        for priority, pattern in ((3, 'plain'), (18, 'needle')):
            _rule(pattern, ClassificationRule.MATCH_REGEX, ClassificationRule.STATUS_ALERT,
                  whole_log=True, priority=priority, description=f'alert {priority}')
        _exact_texts()  # fill the pool
        _rule('a line with needle inside', status=ClassificationRule.STATUS_CLEAN)
        invalidate_rule_buckets_cache('shared')
        from_pool = analyze_log_text(LOG, log_type='FRST')

        def from_database(rule_set_key=analyzer.SHARED_RULE_SET_KEY):
            return list(analyzer._rule_set_rules(ClassificationRule, rule_set_key))

        invalidate_rule_buckets_cache('shared')
        with mock.patch.object(analyzer, '_pooled_rules', from_database):
            loaded = analyze_log_text(LOG, log_type='FRST')
        self.assertEqual(from_pool, loaded)
        self.assertEqual([line['dominant_status'] for line in loaded['lines']], ['B', 'C', 'G', 'C'])
        self.assertEqual(len(loaded['wholelog_rule_ids']), 2)
        alerts = [warning for warning in loaded['warnings'] if 'alert' in warning.get('code', '')]
        self.assertIn('alert 18', str(alerts[0]))
