"""Admin: adding several file path exclusions at once."""

from django.contrib.auth.models import User
from django.test import TestCase
from django.urls import reverse

from ..models import ParsedFilepathExclusion, SiteConfig

NODE = 'c:\\program files\\nodejs\\node.exe'
CMD = 'c:\\windows\\system32\\cmd.exe'    # in the list by default (migration 0005)


class AddSeveralExclusionsTests(TestCase):
    def setUp(self):
        self.client.force_login(User.objects.create_superuser('boss', password='x'))
        self.url = reverse('admin:fixlist_parsedfilepathexclusion_add_several')
        ParsedFilepathExclusion.objects.get_or_create(normalized_filepath=CMD)

    def _paths(self):
        return set(ParsedFilepathExclusion.objects.values_list('normalized_filepath', flat=True))

    def test_adds_each_path_once_and_drops_cached_rules(self):
        version = SiteConfig.objects.filter(pk=1).values_list('rules_version', flat=True).first() or 0
        response = self.client.post(self.url, {'note': 'interpreter', 'paths': '\r\n'.join([
            'C:\\Program Files\\nodejs\\node.exe', '', f'  "{NODE}"  ', CMD.upper(),
            'C:\\Users\\Bob\\AppData\\Local\\py\\python.exe',
        ])}, follow=True)
        self.assertContains(response, '2 added, 1 already in the list.')
        self.assertContains(response, f'Already in the list: {CMD}')
        self.assertEqual(self._paths(), {CMD, NODE, 'c:\\users\\username\\appdata\\local\\py\\python.exe'})
        self.assertEqual(ParsedFilepathExclusion.objects.get(normalized_filepath=NODE).note, 'interpreter')
        self.assertGreater(SiteConfig.objects.get(pk=1).rules_version, version)

    def test_a_bad_line_adds_nothing(self):
        response = self.client.post(self.url, {'paths': f'{NODE}\nnode.exe'})
        self.assertContains(response, 'Not a full file path: node.exe')
        self.assertEqual(self._paths(), {CMD})

    def test_single_form_refuses_a_duplicate(self):
        python = ParsedFilepathExclusion.objects.create(
            normalized_filepath='C:\\Users\\Bob\\py\\python.exe', is_enabled=False,
        )
        add = reverse('admin:fixlist_parsedfilepathexclusion_add')
        response = self.client.post(add, {'normalized_filepath': 'c:\\users\\Ann\\py\\PYTHON.exe', 'is_enabled': 'on'})
        self.assertContains(response, 'Already in the list (disabled): c:\\users\\username\\py\\python.exe')
        # saving the row itself is no duplicate
        change = reverse('admin:fixlist_parsedfilepathexclusion_change', args=[python.pk])
        response = self.client.post(change, {'normalized_filepath': python.normalized_filepath, 'is_enabled': 'on'})
        self.assertEqual(response.status_code, 302)
        python.refresh_from_db()
        self.assertTrue(python.is_enabled)

    def test_page_is_linked_and_needs_the_permission(self):
        self.assertContains(self.client.get(reverse('admin:fixlist_parsedfilepathexclusion_changelist')), self.url)
        self.assertContains(self.client.get(self.url), 'Add paths')
        self.client.force_login(User.objects.create_user('helper', password='x', is_staff=True))
        self.assertEqual(self.client.get(self.url).status_code, 403)
