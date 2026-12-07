"""The rules tab of /stats/: what the shared rule set is made of."""
from datetime import timedelta

from django.contrib.auth.models import User
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from ..models import ClassificationRule, UserProfile
from ..views.statistics import TOP_N

R = ClassificationRule


class RulesTabTests(TestCase):
    def setUp(self):
        self.client.force_login(User.objects.create_user(username='helper', password='pw'))
        self.alice = User.objects.create_user(username='alice', password='pw')
        self.bob = User.objects.create_user(username='bob', password='pw')
        self.carol = User.objects.create_user(username='carol', password='pw')
        UserProfile.objects.update_or_create(user=self.alice, defaults={'rule_set_mode': 'shared'})
        UserProfile.objects.update_or_create(user=self.bob, defaults={'rule_set_mode': 'shared'})
        UserProfile.objects.update_or_create(user=self.carol, defaults={'rule_set_mode': 'private'})
        self.serial = 0

    def rule(self, owner, status=R.STATUS_CLEAN, match_type=R.MATCH_EXACT, source_name='', days_ago=0, **fields):
        self.serial += 1
        rule = R.objects.create(
            owner=owner, status=status, match_type=match_type, source_text=f'line {self.serial}',
            source_name=source_name, **fields,
        )
        if days_ago:
            R.objects.filter(pk=rule.pk).update(created_at=timezone.now() - timedelta(days=days_ago))
        return rule

    def get(self, **params):
        params.setdefault('tab', 'rules')
        return self.client.get(reverse('statistics'), params)

    def stats(self, **params):
        return self.get(**params).context['rules']

    def test_tab_renders_and_is_active(self):
        self.rule(self.alice)
        response = self.get()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.context['tab'], 'rules')
        self.assertContains(response, 'rulesStatusChart')
        self.assertContains(response, '?tab=rules&amp;start=')

    def test_empty_shared_set_says_so(self):
        self.assertContains(self.get(), 'the shared rule set has no enabled rules')

    def test_counts_only_enabled_rules_of_shared_owners(self):
        self.rule(self.alice, R.STATUS_MALWARE)
        self.rule(self.bob, R.STATUS_PUP)
        self.rule(self.bob, R.STATUS_CLEAN)
        self.rule(self.alice, R.STATUS_MALWARE, is_enabled=False)
        self.rule(self.carol, R.STATUS_MALWARE)                      # private set
        self.rule(self.carol, R.STATUS_MALWARE, is_enabled=False)    # private and disabled
        headline = self.stats()['headline']
        self.assertEqual(
            (headline['total'], headline['malware'], headline['pup'], headline['clean'], headline['disabled']),
            (3, 1, 1, 1, 1),
        )

    def test_status_rows_follow_precedence_with_percentages(self):
        self.rule(self.alice, R.STATUS_CLEAN)
        self.rule(self.alice, R.STATUS_CLEAN)
        self.rule(self.alice, R.STATUS_INFO)
        self.rule(self.alice, R.STATUS_MALWARE)
        rows = self.stats()['statuses']
        self.assertEqual([(r['key'], r['count'], r['pct']) for r in rows], [('B', 1, 25.0), ('C', 2, 50.0), ('I', 1, 25.0)])

    def test_match_type_priority_and_shape(self):
        self.rule(self.alice, match_type=R.MATCH_EXACT)
        self.rule(self.alice, match_type=R.MATCH_SUBSTRING, priority=12)
        self.rule(self.alice, match_type=R.MATCH_SUBSTRING, match_unit=R.MATCH_UNIT_BLOCK, all_log_types=True)
        stats = self.stats()
        self.assertEqual([(r['label'], r['count']) for r in stats['match_types']], [('Exact line', 1), ('Substring', 2)])
        self.assertEqual([(r['label'], r['count']) for r in stats['priorities']], [(19, 1), (12, 1), (7, 1)])
        shapes = {r['label']: r['count'] for r in stats['shapes']}
        self.assertEqual(shapes['block rules'], 1)
        self.assertEqual(shapes['rules for every log type'], 1)
        self.assertEqual(shapes['rules with fact conditions'], 0)

    def test_owner_rows_split_statuses_and_count_added_in_range(self):
        self.rule(self.alice, R.STATUS_MALWARE)
        self.rule(self.alice, R.STATUS_SECURITY)
        self.rule(self.alice, R.STATUS_CLEAN, days_ago=90)
        self.rule(self.bob, R.STATUS_PUP)
        self.rule(self.carol, R.STATUS_MALWARE)
        owners = self.stats()['owners']
        self.assertEqual([o['username'] for o in owners], ['alice', 'bob'])
        alice = owners[0]
        self.assertEqual((alice['total'], alice['statuses'], alice['other'], alice['added']), (3, [1, 0, 1], 1, 2))

    def test_sources_roll_up_by_origin(self):
        self.rule(self.alice, source_name='analyzer-persist:alice')
        self.rule(self.bob, source_name='analyzer-persist:bob')
        self.rule(self.alice, source_name='web-add-rule:alice')
        self.rule(self.alice, source_name='clean.txt')
        self.rule(self.alice, source_name='malext.io')
        self.rule(self.alice)
        stats = self.stats()
        self.assertEqual(
            [(r['label'], r['count']) for r in stats['origins']],
            [('analyzer-persist', 2), ('imported lists', 2), ('(none)', 1), ('web-add-rule', 1)],
        )
        self.assertIn(('(none)', 1), [(r['label'], r['count']) for r in stats['sources']])

    def test_sources_past_top_n_become_one_other_row(self):
        for i in range(TOP_N + 3):
            self.rule(self.alice, source_name=f'list{i:02}.txt')
        sources = self.stats()['sources']
        self.assertEqual(len(sources), TOP_N + 1)
        self.assertEqual((sources[-1]['label'], sources[-1]['count']), ('other (3 sources)', 3))

    def test_growth_counts_rules_added_per_bucket_and_running_total(self):
        self.rule(self.alice, days_ago=200)     # before the default 30-day range
        self.rule(self.alice, days_ago=3)
        self.rule(self.bob, days_ago=3)
        self.rule(self.bob)
        stats = self.stats()
        added = {s['username']: s['data'] for s in stats['added_series']['series']}
        self.assertEqual(sum(added['alice']), 1)
        self.assertEqual(sum(added['bob']), 2)
        totals = stats['total_series']['series'][0]['data']
        self.assertEqual(len(totals), len(stats['added_series']['days']))
        self.assertEqual((totals[0], totals[-1]), (1, 4))
        self.assertEqual(stats['headline']['added'], 3)

    def test_all_time_reaches_back_to_the_oldest_rule(self):
        # Rules older than every upload and fixlist snapshot (here: there are
        # none) must still fall in "all time", so everything counts as added.
        self.rule(self.alice, days_ago=200)
        self.rule(self.bob, days_ago=40)
        self.rule(self.bob)
        response = self.get(all='1')
        stats = response.context['rules']
        self.assertEqual(stats['headline']['added'], stats['headline']['total'])
        self.assertEqual(stats['total_series']['series'][0]['data'][-1], 3)
        oldest = timezone.localdate(timezone.now() - timedelta(days=200))
        self.assertEqual(response.context['start_date'], oldest.isoformat())

    def test_a_start_date_before_the_snapshots_is_kept_on_the_rules_tab(self):
        self.rule(self.alice, days_ago=200)
        start = timezone.localdate() - timedelta(days=150)
        response = self.get(start=start.isoformat())
        self.assertEqual(response.context['start_date'], start.isoformat())

    def test_other_tabs_keep_their_own_all_time_floor(self):
        self.rule(self.alice, days_ago=200)
        response = self.client.get(reverse('statistics'), {'tab': 'performance', 'all': '1'})
        window_start = timezone.localdate() - timedelta(days=29)
        self.assertEqual(response.context['start_date'], window_start.isoformat())


class TagChoicesRideAlongTests(TestCase):
    """The tabs without tag stats (centralbox, performance, rules) carry the logs tab's tag
    choices along unchecked, so switching back keeps them. The users tab checks them against
    the tags it knows: test_statistics_users.UsersTabTests.test_tab_keeps_range_and_tag_choices."""

    @classmethod
    def setUpTestData(cls):
        cls.helper = User.objects.create_user(username='helper', password='pw')

    def setUp(self):
        self.client.force_login(self.helper)

    def test_tag_choices_ride_along(self):
        # (tab, query, carry_params exactly or None = not checked, carry_params contains, hidden inputs)
        rows = [
            ('centralbox', {'tag_category': ''}, [('tag_category', '')], [],
             ['<input type="hidden" name="tag_category" value="">']),
            ('performance', {'tag_category': '3', 'tags': ['5']}, None, [('tag_category', '3'), ('tags', 5)], []),
            ('rules', {'tag_category': '5', 'tags': ['3']}, None, [('tags', 3)], []),
        ]
        for tab, query, carry_exactly, carry_contains, hidden_inputs in rows:
            with self.subTest(tab=tab):
                response = self.client.get(reverse('statistics'), {'tab': tab, **query})

                if carry_exactly is not None:
                    self.assertEqual(response.context['carry_params'], carry_exactly)
                for param in carry_contains:
                    self.assertIn(param, response.context['carry_params'])
                for html in hidden_inputs:
                    self.assertContains(response, html, html=True)


class OtherTabsStillRenderTests(TestCase):
    def test_every_tab_renders(self):
        self.client.force_login(User.objects.create_user(username='helper', password='pw'))
        for tab in ('logs', 'users', 'centralbox', 'performance', 'rules'):
            with self.subTest(tab=tab):
                response = self.client.get(reverse('statistics'), {'tab': tab})
                self.assertEqual(response.status_code, 200)
                self.assertContains(response, '>rules</a>')
