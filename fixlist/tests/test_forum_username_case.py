"""Forum usernames are case-insensitive everywhere (fixlist/forum_names.py):
"Bob" and "bob" are one forum user, and each keeps the spelling it was typed in."""

from django.contrib.auth.models import User
from django.db import IntegrityError, transaction
from django.test import TestCase
from django.urls import reverse

from ..forum_names import distinct_names, name_q, spelled_as
from ..models import (
    Fixlist, InfectionCase, InfectionCaseFixlist, InfectionCaseLog, InfectionCaseUsername, SpamFilterHit, UploadedLog,
)
from ..username_merge import rename_forum_usernames, same_user_groups
from ..views.statistics_spam import _top_forum_names
from .test_machine_signals import ADDITION
from .test_username_merge import add_log, group_names


def make_log(upload_id, username, **extra):
    return UploadedLog.objects.create(
        upload_id=upload_id, forum_username=username, original_filename='log.txt', content='x', **extra,
    )


class ForumNamesHelperTests(TestCase):
    def test_distinct_names_keeps_the_most_common_spelling(self):
        self.assertEqual(distinct_names(['bob', 'Bob', 'Bob', 'alice', 'ALICE']), ['alice', 'Bob'])
        self.assertEqual(distinct_names({'bob': 1, 'BOB': 3, 'carl': 1}), ['BOB', 'carl'])

    def test_spelled_as_picks_the_listed_spelling(self):
        self.assertEqual(spelled_as('bob', ['alice', 'Bob']), 'Bob')
        self.assertEqual(spelled_as('dave', ['alice', 'Bob']), 'dave')

    def test_name_q_ignores_case_and_spaces(self):
        make_log('one', 'Bob')
        make_log('two', 'bob')
        make_log('three', 'robert')
        found = UploadedLog.objects.filter(name_q('forum_username', ' BOB ')).values_list('upload_id', flat=True)
        self.assertEqual(sorted(found), ['one', 'two'])

    def test_a_name_always_matches_its_own_spelling(self):
        # Python's lower() and the database's LOWER() disagree on these letters
        # (Turkish dotted capital I, Greek final sigma).
        for upload_id, name in (('turkish', 'İbrahim'), ('greek', 'ΟΔΟΣ')):
            make_log(upload_id, name)
            found = UploadedLog.objects.filter(name_q('forum_username', name)).values_list('upload_id', flat=True)
            self.assertEqual(list(found), [upload_id])

    def test_no_names_match_nothing(self):
        make_log('one', 'Bob')
        self.assertFalse(UploadedLog.objects.filter(name_q('forum_username', ['', '  '])).exists())


class CaseUsernameCaseTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username='alice', password='password123')
        self.client.login(username='alice', password='password123')

    def create(self, **fields):
        data = {'username': 'Bob', 'auto_assign_new_items': '1', **fields}
        self.client.post(reverse('create_infection_case'), data)
        return InfectionCase.objects.get(owner=self.user)

    def test_new_logs_and_fixlists_join_a_case_in_any_case(self):
        case = self.create(other_usernames='Second')
        lower = make_log('new-lower', 'bob')
        upper = make_log('new-upper', 'SECOND')
        fixlist = Fixlist.objects.create(owner=self.user, username='BOB', content='x')
        self.assertTrue(InfectionCaseLog.objects.filter(case=case, uploaded_log=lower).exists())
        self.assertTrue(InfectionCaseLog.objects.filter(case=case, uploaded_log=upper).exists())
        self.assertTrue(InfectionCaseFixlist.objects.filter(case=case, fixlist=fixlist).exists())

    def test_a_case_collects_logs_of_its_exact_non_ascii_name(self):
        case = self.create(username='İbrahim')
        log = make_log('new-turkish', 'İbrahim')
        self.assertTrue(InfectionCaseLog.objects.filter(case=case, uploaded_log=log).exists())

    def test_seed_picks_up_other_spellings(self):
        case = self.create()
        log = make_log('seed-lower', 'bob', recipient_user=self.user)
        fixlist = Fixlist.objects.create(owner=self.user, username='BOB', content='x')
        InfectionCaseLog.objects.filter(case=case).delete()
        InfectionCaseFixlist.objects.filter(case=case).delete()
        self.client.post(reverse('view_infection_case', args=[case.case_id]), {'action': 'seed_username_items'})
        self.assertTrue(InfectionCaseLog.objects.filter(case=case, uploaded_log=log).exists())
        self.assertTrue(InfectionCaseFixlist.objects.filter(case=case, fixlist=fixlist).exists())

    def test_adding_another_spelling_needs_no_confirmation(self):
        case = self.create()
        log = make_log('manual-lower', 'bob', recipient_user=self.user)
        InfectionCaseLog.objects.filter(case=case).delete()
        response = self.client.post(reverse('infection_case_add_items', args=[case.case_id]),
                                    {'selected_upload_ids': ['manual-lower']})
        self.assertEqual(response.status_code, 302)
        self.assertTrue(InfectionCaseLog.objects.filter(case=case, uploaded_log=log).exists())
        log.refresh_from_db()
        self.assertEqual(log.forum_username, 'bob')

    def test_other_usernames_drop_case_variants(self):
        case = self.create(other_usernames='bob, Second, SECOND, third')
        self.assertEqual(case.extra_username_list(), ['Second', 'third'])
        case.set_extra_usernames(['second', 'third'])
        self.assertEqual(case.extra_username_list(), ['third', 'second'])

    def test_database_rejects_case_variants_on_one_case(self):
        case = self.create()
        InfectionCaseUsername.objects.create(case=case, username='x')
        with self.assertRaises(IntegrityError), transaction.atomic():
            InfectionCaseUsername.objects.create(case=case, username='X')


class ListFilterCaseTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username='alice', password='password123')
        self.client.login(username='alice', password='password123')

    def test_uploads_filter_and_dropdown_ignore_case(self):
        make_log('log-upper', 'Bob', recipient_user=self.user)
        make_log('log-upper-2', 'Bob', recipient_user=self.user)
        make_log('log-lower', 'bob', recipient_user=self.user)
        make_log('log-other', 'carl', recipient_user=self.user)
        response = self.client.get(reverse('uploaded_logs'), {'u': 'BOB', 'channel': 'mine'})
        listed = sorted(log.upload_id for log in response.context['uploads'])
        self.assertEqual(listed, ['log-lower', 'log-upper', 'log-upper-2'])
        self.assertEqual(list(response.context['all_usernames']), ['Bob', 'carl'])
        self.assertEqual(response.context['username_filter'], 'Bob')

    def test_fixlists_filter_and_dropdown_ignore_case(self):
        Fixlist.objects.create(owner=self.user, username='Bob', content='x')
        Fixlist.objects.create(owner=self.user, username='bob', content='y')
        Fixlist.objects.create(owner=self.user, username='carl', content='z')
        response = self.client.get(reverse('dashboard'), {'u': 'bob'})
        self.assertEqual(sorted(f.username for f in response.context['fixlists']), ['Bob', 'bob'])
        self.assertEqual(len(response.context['all_usernames']), 2)

    def test_merging_spellings_of_one_name_does_not_ask_for_a_name(self):
        make_log('merge-a', 'Bob', recipient_user=self.user)
        make_log('merge-b', 'bob', recipient_user=self.user)
        response = self.client.post(reverse('uploaded_logs'), {
            'action': 'merge', 'selected_upload_ids': ['merge-a', 'merge-b'],
        })
        self.assertEqual(response.status_code, 302)
        merged = UploadedLog.objects.get(deleted_at__isnull=True)
        self.assertEqual(merged.forum_username, 'Bob')


class UsernameMergeCaseTests(TestCase):
    def test_spellings_of_one_name_are_not_offered_as_two(self):
        add_log('bob-1', ADDITION, 'Bob')
        add_log('bob-2', ADDITION, 'bob')
        add_log('bob-3', ADDITION, 'Bob')
        self.assertEqual(same_user_groups(), [])
        add_log('robert-1', ADDITION.replace('Bob', 'Robert'), 'robert')
        groups = same_user_groups()
        self.assertEqual(group_names(groups), [['Bob', 'robert']])
        self.assertEqual(groups[0]['names'][0]['logs'], 3)

    def test_groups_list_names_python_and_the_database_lower_differently(self):
        add_log('turkish-1', ADDITION, 'İbrahim')
        add_log('robert-1', ADDITION.replace('Bob', 'Robert'), 'robert')
        self.assertEqual(group_names(same_user_groups()), [['robert', 'İbrahim']])

    def test_rename_covers_every_spelling(self):
        upper = make_log('ren-upper', 'Bob')
        lower = make_log('ren-lower', 'bob')
        user = User.objects.create_user(username='helper', password='pw')
        fixlist = Fixlist.objects.create(owner=user, username='BOB', content='x')
        case = InfectionCase.objects.create(owner=user, username='bob', is_training=True)
        counts = rename_forum_usernames(['bob'], 'Robert')
        self.assertEqual(counts, {'logs': 2, 'fixlists': 1, 'cases': 1})
        for row in (upper, lower, fixlist, case):
            row.refresh_from_db()
        self.assertEqual((upper.forum_username, lower.forum_username), ('Robert', 'Robert'))
        self.assertEqual((fixlist.username, case.username), ('Robert', 'Robert'))

    def test_rename_to_another_spelling_of_the_same_name_does_nothing(self):
        make_log('same-lower', 'bob')
        self.assertEqual(rename_forum_usernames(['bob'], 'Bob'), {'logs': 0, 'fixlists': 0, 'cases': 0})


class SpamStatsCaseTests(TestCase):
    def test_top_usernames_fold_case(self):
        for name in ('Spammer', 'spammer', 'spammer', 'other'):
            SpamFilterHit.objects.create(rule_name='r', forum_username=name, content_length=1)
        self.assertEqual(
            _top_forum_names(SpamFilterHit.objects.all()),
            [{'name': 'spammer', 'count': 3}, {'name': 'other', 'count': 1}],
        )
