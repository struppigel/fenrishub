"""The profile page's tabs: one form for the settings, so a save from any tab
keeps the others, and the api tokens with forms of their own."""

import re

from django.test import TestCase
from django.urls import reverse

from ..models import UserProfile
from .uploaded_log_shared_setup import UploadedLogSharedSetupMixin


class ProfileTabsTests(UploadedLogSharedSetupMixin, TestCase):

    def test_every_setting_is_in_a_pane_of_the_one_form(self):
        self.client.login(username='alice', password='password123')
        page = self.client.get(reverse('profile')).content.decode()
        form = re.search(r'<form method="post" id="profileForm"[^>]*>.*?</form>', page, re.S).group(0)
        self.assertEqual(re.findall(r'data-profile-tab="(\w+)"', page), ['general', 'texts', 'rules', 'tokens'])
        self.assertEqual(re.findall(r'data-profile-pane="(\w+)"', page), ['general', 'texts', 'rules', 'tokens'])
        self.assertEqual(re.findall(r'data-profile-pane="(\w+)"', form), ['general', 'texts', 'rules'])
        for name in ('word_wrap', 'uploads_all_channels_default', 'merge_first_log_type', 'frst_fix_message',
                     'analyzer_fixlist_template', 'rule_set_mode'):
            with self.subTest(name):
                self.assertEqual(form.count(f'name="{name}"'), 1)

    def test_api_tokens_are_a_tab_with_its_own_forms(self):
        self.client.login(username='alice', password='password123')
        page = self.client.get(reverse('profile')).content.decode()
        pane = page[page.index('id="profilePaneTokens"'):]
        self.assertIn('create token', pane)
        self.assertIn(f'<form method="post" action="{reverse("api_tokens")}" class="api-create">', pane)
        # The tab replaces the entry in the menu under the helper's name.
        self.assertNotIn(f'href="{reverse("api_tokens")}"', page)
        self.assertIn('data-open-tab=""', page)

    def test_the_tokens_address_opens_the_tab_and_saves_settings_to_the_profile(self):
        self.client.login(username='alice', password='password123')
        page = self.client.get(reverse('api_tokens')).content.decode()
        self.assertIn('data-open-tab="tokens"', page)
        self.assertIn(f'id="profileForm" action="{reverse("profile")}"', page)

    def test_forced_helper_posts_the_private_mode(self):
        UserProfile.objects.update_or_create(user=self.user, defaults={'force_private_rule_set': True})
        self.client.login(username='alice', password='password123')
        self.assertContains(
            self.client.get(reverse('profile')), '<input type="hidden" name="rule_set_mode" value="private">', html=True,
        )
