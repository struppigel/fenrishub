from datetime import timedelta
from unittest.mock import patch

from django.contrib.auth.models import AnonymousUser, User
from django.contrib.messages import get_messages
from django.core.management import call_command
from django.http import Http404, HttpResponse
from django.db import transaction
from django.test import RequestFactory, TestCase
from django.urls import reverse
from django.utils import timezone

from ..models import AccessLog, Fixlist, UploadedLog
from ..views import shared_fixlist_view


def _make_user(username, password="password123"):
    return User.objects.create_user(username=username, password=password)


def _make_fixlist(owner, username="My Fixlist", content="line-1", **kwargs):
    return Fixlist.objects.create(owner=owner, username=username, content=content, **kwargs)


class FixlistSoftDeleteTests(TestCase):
    def setUp(self):
        self.user = _make_user("alice")
        self.client.login(username="alice", password="password123")
        self.fixlist = _make_fixlist(self.user)

    def test_trashed_fixlist_excluded_from_dashboard(self):
        active = _make_fixlist(self.user, username="Active")
        _make_fixlist(self.user, username="Trashed", deleted_at=timezone.now())

        response = self.client.get(reverse("dashboard"))

        self.assertContains(response, "Active")
        self.assertNotContains(response, "Trashed")

    def test_dashboard_shows_trash_count(self):
        _make_fixlist(self.user, deleted_at=timezone.now())
        _make_fixlist(self.user, deleted_at=timezone.now())

        response = self.client.get(reverse("dashboard"))

        self.assertContains(response, "trash (2)")

    def test_dashboard_shows_no_count_when_trash_empty(self):
        _make_fixlist(self.user)

        response = self.client.get(reverse("dashboard"))

        self.assertNotContains(response, "trash (")
        self.assertContains(response, ">trash<")


class DashboardSearchAndFilterTests(TestCase):
    def setUp(self):
        self.user = _make_user("alice")
        self.client.login(username="alice", password="password123")

    def test_dashboard_search_filters_by_username(self):
        _make_fixlist(self.user, username="amber_meadow")
        _make_fixlist(self.user, username="quiet_forest")

        response = self.client.get(reverse("dashboard"), {"q": "amber"})
        listed = {f.username for f in response.context["fixlists"]}

        self.assertEqual(listed, {"amber_meadow"})

    def test_dashboard_search_filters_by_share_token(self):
        first = _make_fixlist(self.user, username="hits")
        _make_fixlist(self.user, username="misses")
        token_fragment = first.share_token[:8]

        response = self.client.get(reverse("dashboard"), {"q": token_fragment})
        listed = {f.username for f in response.context["fixlists"]}

        self.assertEqual(listed, {"hits"})

    def test_dashboard_user_dropdown_filters_by_username(self):
        _make_fixlist(self.user, username="alpha_user")
        _make_fixlist(self.user, username="beta_user")

        response = self.client.get(reverse("dashboard"), {"u": "alpha_user"})
        listed = {f.username for f in response.context["fixlists"]}

        self.assertEqual(listed, {"alpha_user"})

    def test_dashboard_user_dropdown_lists_all_active_usernames(self):
        _make_fixlist(self.user, username="alpha_user")
        _make_fixlist(self.user, username="beta_user")
        _make_fixlist(self.user, username="trashed_user", deleted_at=timezone.now())

        response = self.client.get(reverse("dashboard"))
        usernames = list(response.context["all_usernames"])

        self.assertIn("alpha_user", usernames)
        self.assertIn("beta_user", usernames)
        self.assertNotIn("trashed_user", usernames)

    def test_dashboard_pagination_preserves_filters(self):
        for index in range(11):
            _make_fixlist(self.user, username=f"paged_{index}")

        response = self.client.get(reverse("dashboard"), {"q": "paged"})

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "page=2")
        self.assertContains(response, "q=paged")

    def test_dashboard_bulk_delete_moves_fixlists_to_trash(self):
        first = _make_fixlist(self.user, username="bulk_del_1")
        second = _make_fixlist(self.user, username="bulk_del_2")

        self.client.post(
            reverse("dashboard"),
            {"action": "delete_selected", "selected_pks": [first.pk, second.pk]},
        )

        first.refresh_from_db()
        second.refresh_from_db()
        self.assertIsNotNone(first.deleted_at)
        self.assertIsNotNone(second.deleted_at)

    def test_dashboard_bulk_delete_cannot_affect_other_users(self):
        bob = _make_user("bob")
        bobs = _make_fixlist(bob, username="bobs_active")

        self.client.post(
            reverse("dashboard"),
            {"action": "delete_selected", "selected_pks": [bobs.pk]},
        )

        bobs.refresh_from_db()
        self.assertIsNone(bobs.deleted_at)


class FixlistsTrashViewTests(TestCase):
    def setUp(self):
        self.user = _make_user("alice")
        self.client.login(username="alice", password="password123")

    def _trashed(self, username="Trashed", **kwargs):
        return _make_fixlist(self.user, username=username, deleted_at=timezone.now(), **kwargs)

    def test_trash_view_requires_login(self):
        self.client.logout()
        response = self.client.get(reverse("fixlists_trash"))
        self.assertEqual(response.status_code, 302)
        self.assertIn(reverse("login"), response.url)

    def test_trash_view_shows_trashed_fixlists(self):
        self._trashed(username="In Trash")

        response = self.client.get(reverse("fixlists_trash"))

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "In Trash")

    def test_trash_view_excludes_active_fixlists(self):
        _make_fixlist(self.user, username="Active")
        self._trashed(username="Trashed")

        response = self.client.get(reverse("fixlists_trash"))

        self.assertNotContains(response, "Active")
        self.assertContains(response, "Trashed")

    def test_trash_view_scoped_to_owner(self):
        other = _make_user("bob")
        _make_fixlist(other, username="Bob Trash", deleted_at=timezone.now())

        response = self.client.get(reverse("fixlists_trash"))

        self.assertNotContains(response, "Bob Trash")

    # --- restore ---

    def test_restore_clears_deleted_at(self):
        fixlist = self._trashed()

        self.client.post(reverse("fixlists_trash"), {"action": "restore", "pk": fixlist.pk})

        fixlist.refresh_from_db()
        self.assertIsNone(fixlist.deleted_at)

    def test_restore_fixlist_appears_in_dashboard(self):
        fixlist = self._trashed(username="Restore Me")

        self.client.post(reverse("fixlists_trash"), {"action": "restore", "pk": fixlist.pk})

        response = self.client.get(reverse("dashboard"))
        self.assertContains(response, "Restore Me")

    def test_restore_redirects_to_trash(self):
        fixlist = self._trashed()

        response = self.client.post(
            reverse("fixlists_trash"), {"action": "restore", "pk": fixlist.pk}
        )

        self.assertRedirects(response, reverse("fixlists_trash"))

    def test_restore_cannot_affect_other_users_fixlist(self):
        other = _make_user("bob")
        fixlist = _make_fixlist(other, username="Bob Trash", deleted_at=timezone.now())

        response = self.client.post(
            reverse("fixlists_trash"), {"action": "restore", "pk": fixlist.pk}
        )

        self.assertEqual(response.status_code, 404)
        fixlist.refresh_from_db()
        self.assertIsNotNone(fixlist.deleted_at)

    # --- permanent delete ---

    def test_permanent_delete_removes_record(self):
        fixlist = self._trashed()

        self.client.post(
            reverse("fixlists_trash"), {"action": "delete_permanent", "pk": fixlist.pk}
        )

        self.assertFalse(Fixlist.objects.filter(pk=fixlist.pk).exists())

    def test_permanent_delete_redirects_to_trash(self):
        fixlist = self._trashed()

        response = self.client.post(
            reverse("fixlists_trash"), {"action": "delete_permanent", "pk": fixlist.pk}
        )

        self.assertRedirects(response, reverse("fixlists_trash"))

    def test_permanent_delete_only_works_on_trashed(self):
        fixlist = _make_fixlist(self.user, username="Active")

        response = self.client.post(
            reverse("fixlists_trash"), {"action": "delete_permanent", "pk": fixlist.pk}
        )

        self.assertEqual(response.status_code, 404)
        self.assertTrue(Fixlist.objects.filter(pk=fixlist.pk).exists())

    def test_permanent_delete_cannot_affect_other_users_fixlist(self):
        other = _make_user("bob")
        fixlist = _make_fixlist(other, deleted_at=timezone.now())

        response = self.client.post(
            reverse("fixlists_trash"), {"action": "delete_permanent", "pk": fixlist.pk}
        )

        self.assertEqual(response.status_code, 404)
        self.assertTrue(Fixlist.objects.filter(pk=fixlist.pk).exists())

    # --- empty trash ---

    def test_empty_trash_removes_all_user_trashed_fixlists(self):
        self._trashed(username="One")
        self._trashed(username="Two")

        self.client.post(reverse("fixlists_trash"), {"action": "empty_trash"})

        self.assertFalse(
            Fixlist.objects.filter(owner=self.user, deleted_at__isnull=False).exists()
        )

    def test_empty_trash_does_not_affect_active_fixlists(self):
        active = _make_fixlist(self.user, username="Active")
        self._trashed(username="Gone")

        self.client.post(reverse("fixlists_trash"), {"action": "empty_trash"})

        self.assertTrue(Fixlist.objects.filter(pk=active.pk).exists())

    def test_empty_trash_does_not_affect_other_users_fixlists(self):
        other = _make_user("bob")
        bob_trashed = _make_fixlist(other, deleted_at=timezone.now())

        self.client.post(reverse("fixlists_trash"), {"action": "empty_trash"})

        self.assertTrue(Fixlist.objects.filter(pk=bob_trashed.pk).exists())

    def test_empty_trash_redirects_to_trash(self):
        response = self.client.post(reverse("fixlists_trash"), {"action": "empty_trash"})
        self.assertRedirects(response, reverse("fixlists_trash"))

    def test_empty_trash_count_excludes_cascaded_rows(self):
        first = self._trashed(username="One")
        second = self._trashed(username="Two")
        for _ in range(3):
            AccessLog.objects.create(fixlist=first)
        for _ in range(5):
            AccessLog.objects.create(fixlist=second)

        response = self.client.post(reverse("fixlists_trash"), {"action": "empty_trash"})

        messages_list = list(get_messages(response.wsgi_request))
        self.assertEqual(len(messages_list), 1)
        self.assertEqual(
            str(messages_list[0]),
            "Trash emptied (2 fixlist(s) permanently deleted).",
        )

    # --- search and filter ---

    def test_trash_search_filters_by_username(self):
        self._trashed(username="amber_meadow")
        self._trashed(username="quiet_forest")

        response = self.client.get(reverse("fixlists_trash"), {"q": "amber"})
        listed = {f.username for f in response.context["fixlists"]}

        self.assertEqual(listed, {"amber_meadow"})

    def test_trash_user_dropdown_filters_by_username(self):
        self._trashed(username="zed")
        self._trashed(username="yan")

        response = self.client.get(reverse("fixlists_trash"), {"u": "zed"})
        listed = {f.username for f in response.context["fixlists"]}

        self.assertEqual(listed, {"zed"})

    def test_trash_pagination_preserves_filters(self):
        for index in range(11):
            self._trashed(username=f"paged_{index}")

        response = self.client.get(reverse("fixlists_trash"), {"q": "paged"})

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "page=2")
        self.assertContains(response, "q=paged")

    # --- bulk actions ---

    def test_trash_bulk_restore_clears_deleted_at(self):
        first = self._trashed(username="bulk_restore_1")
        second = self._trashed(username="bulk_restore_2")

        self.client.post(
            reverse("fixlists_trash"),
            {"action": "restore_selected", "selected_pks": [first.pk, second.pk]},
        )

        first.refresh_from_db()
        second.refresh_from_db()
        self.assertIsNone(first.deleted_at)
        self.assertIsNone(second.deleted_at)

    def test_trash_bulk_delete_permanent_removes_records(self):
        first = self._trashed(username="bulk_perm_1")
        second = self._trashed(username="bulk_perm_2")

        self.client.post(
            reverse("fixlists_trash"),
            {"action": "delete_permanent_selected", "selected_pks": [first.pk, second.pk]},
        )

        self.assertFalse(Fixlist.objects.filter(pk__in=[first.pk, second.pk]).exists())

    def test_trash_bulk_actions_cannot_affect_other_users(self):
        bob = _make_user("bob")
        bobs_trash = _make_fixlist(bob, username="bobs_trash", deleted_at=timezone.now())

        self.client.post(
            reverse("fixlists_trash"),
            {"action": "delete_permanent_selected", "selected_pks": [bobs_trash.pk]},
        )

        self.assertTrue(Fixlist.objects.filter(pk=bobs_trash.pk).exists())

    def test_trash_bulk_restore_rejects_active_fixlist(self):
        active = _make_fixlist(self.user, username="active")

        self.client.post(
            reverse("fixlists_trash"),
            {"action": "restore_selected", "selected_pks": [active.pk]},
        )

        active.refresh_from_db()
        self.assertIsNone(active.deleted_at)


class TrashedFixlistGuestAccessTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = _make_user("alice")
        cls.other = _make_user("bob")
        cls.fixlist = _make_fixlist(cls.user, deleted_at=timezone.now())

    def setUp(self):
        self.factory = RequestFactory()

    def test_shared_view_returns_404_for_non_owner_on_trashed_fixlist(self):
        # Called directly: the view itself raises Http404 for anyone but the owner.
        for viewer, user in (("anonymous", AnonymousUser()), ("other logged-in user", self.other)):
            with self.subTest(viewer=viewer):
                request = self.factory.get(
                    reverse("shared_fixlist", args=[self.fixlist.share_token])
                )
                request.user = user

                with self.assertRaises(Http404):
                    shared_fixlist_view(request, token=self.fixlist.share_token)

    def test_trashed_fixlist_access_by_viewer(self):
        # Only the owner still reaches a trashed fixlist through its share token.
        # (endpoint, client method, viewer, expected status); viewer None = anonymous.
        rows = [
            ("shared_fixlist", "get", "owner", 200),
            ("download_fixlist", "get", None, 404),
            ("download_fixlist", "get", "other", 404),
            ("download_fixlist", "get", "owner", 200),
            ("copy_api", "post", None, 404),
            ("copy_api", "post", "other", 404),
            ("copy_api", "post", "owner", 200),
        ]
        viewers = {"owner": self.user, "other": self.other}
        for endpoint, method, viewer, expected_status in rows:
            with self.subTest(endpoint=endpoint, viewer=viewer or "anonymous"):
                self.client.logout()
                if viewer:
                    self.client.force_login(viewers[viewer])

                response = getattr(self.client, method)(
                    reverse(endpoint, args=[self.fixlist.share_token])
                )

                self.assertEqual(response.status_code, expected_status)

    # --- active fixlists unaffected ---

    def test_shared_view_accessible_for_anonymous_when_not_trashed(self):
        active = _make_fixlist(self.user, username="Public")
        request = self.factory.get(reverse("shared_fixlist", args=[active.share_token]))
        request.user = AnonymousUser()

        with patch("fixlist.views.fixlists.render", return_value=HttpResponse("ok")) as mock_render:
            response = shared_fixlist_view(request, token=active.share_token)

        self.assertEqual(response.status_code, 200)


class FixlistPurgeOldTrashTests(TestCase):
    def setUp(self):
        self.user = _make_user("alice")
        self.client.login(username="alice", password="password123")
        self.active = _make_fixlist(self.user, username="Active")

    def _old_deleted_at(self):
        return timezone.now() - timedelta(days=8)

    def _recent_deleted_at(self):
        return timezone.now() - timedelta(days=1)

    def _trash_active(self):
        """Trigger a trash action (which calls _purge_old_trash)."""
        self.client.post(
            reverse("view_fixlist", args=[self.active.pk]),
            {"action": "delete"},
        )

    def _fixlist_created_days_ago(self, days, username):
        fixlist = _make_fixlist(self.user, username=username)
        Fixlist.objects.filter(pk=fixlist.pk).update(created_at=timezone.now() - timedelta(days=days))
        return fixlist

    def _upload(self, upload_id, deleted_at=None, created_days_ago=None):
        upload = UploadedLog.objects.create(
            upload_id=upload_id,
            forum_username="test_user",
            original_filename="x.txt",
            content="payload",
            deleted_at=deleted_at,
        )
        if created_days_ago is not None:
            UploadedLog.objects.filter(pk=upload.pk).update(
                created_at=timezone.now() - timedelta(days=created_days_ago),
            )
        return upload

    def test_purge_old_trash(self):
        """What triggers the purge x what the record is -> does it still exist afterwards?"""
        trash_action = self._trash_active
        purge_command = lambda: call_command("purge_old_trash", verbosity=0)  # noqa: E731
        # (old test name, trigger, record to check, still exists?)
        rows = [
            ("trashing_fixlist_purges_old_fixlist_trash", trash_action,
             lambda: _make_fixlist(self.user, username="Old", deleted_at=self._old_deleted_at()), False),
            ("trashing_fixlist_keeps_recent_fixlist_trash", trash_action,
             lambda: _make_fixlist(self.user, username="Recent", deleted_at=self._recent_deleted_at()), True),
            ("trashing_fixlist_does_not_delete_active_fixlists", trash_action,
             lambda: _make_fixlist(self.user, username="Other Active"), True),
            ("trashing_fixlist_also_purges_old_upload_trash", trash_action,
             lambda: self._upload("old-trash", deleted_at=self._old_deleted_at()), False),
            ("purge_command_deletes_old_fixlists", purge_command,
             lambda: _make_fixlist(self.user, username="Old", deleted_at=self._old_deleted_at()), False),
            ("purge_command_keeps_recent_fixlists", purge_command,
             lambda: _make_fixlist(self.user, username="Recent", deleted_at=self._recent_deleted_at()), True),
            ("purge_command_keeps_active_fixlists", purge_command, lambda: self.active, True),
            ("purge_command_hard_deletes_fixlists_older_than_30_days", purge_command,
             lambda: self._fixlist_created_days_ago(31, "Ancient"), False),
            ("purge_command_keeps_fixlists_under_30_days", purge_command,
             lambda: self._fixlist_created_days_ago(15, "Recent"), True),
            ("purge_command_hard_deletes_uploads_older_than_30_days", purge_command,
             lambda: self._upload("ancient-upload", created_days_ago=31), False),
        ]
        for name, trigger, make_record, still_exists in rows:
            # Each row runs in a savepoint that is rolled back, so the trash action or
            # purge of one row never changes what the next row starts from.
            with self.subTest(name), transaction.atomic():
                record = make_record()

                trigger()

                self.assertEqual(type(record).objects.filter(pk=record.pk).exists(), still_exists)
                transaction.set_rollback(True)
