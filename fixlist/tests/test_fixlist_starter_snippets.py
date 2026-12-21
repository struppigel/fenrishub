"""{SNIPPET:id:name} placeholders in the analyzer's fixlist starter."""

from django.contrib.messages import get_messages
from django.test import TestCase
from django.urls import reverse

from ..models import FixlistSnippet, UserProfile
from ..views.auth import effective_analyzer_fixlist_template
from ..views.snippets import snippet_token, starter_snippet_choices
from .uploaded_log_shared_setup import UploadedLogSharedSetupMixin


class FixlistStarterSnippetTests(UploadedLogSharedSetupMixin, TestCase):

    def setUp(self):
        super().setUp()
        self.client.login(username='alice', password='password123')

    def _snippet(self, name='temp cleanup', content='EmptyTemp:', owner=None, **fields):
        return FixlistSnippet.objects.create(owner=owner or self.user, name=name, content=content, **fields)

    def _starter(self, text):
        UserProfile.objects.update_or_create(user=self.user, defaults={'analyzer_fixlist_template': text})
        self.user.refresh_from_db()
        return effective_analyzer_fixlist_template(self.user)

    def test_analyzer_gets_the_current_content(self):
        snippet = self._snippet(content='cmd: one\r\ncmd: two\r\n')
        text = f'Start::\n{snippet_token(snippet, self.user)}\nEnd::'
        self.assertEqual(self._starter(text), 'Start::\ncmd: one\ncmd: two\nEnd::')
        snippet.name, snippet.content = 'renamed', 'cmd: new'
        snippet.save()
        page = self.client.get(reverse('log_analyzer'))
        self.assertEqual(page.context['initial_selected_lines'], 'Start::\ncmd: new\nEnd::')

    def test_content_is_not_read_as_a_pattern_or_scanned_again(self):
        inner = self._snippet(name='inner', content='INNER')
        content = r'Reg: \1 \g<0> ' + snippet_token(inner, self.user)
        outer = self._snippet(name='outer', content=content)
        self.assertEqual(self._starter(snippet_token(outer, self.user)), content)

    def test_missing_and_private_snippets_stay_visible(self):
        private = self._snippet(owner=self.other_user, content='SECRET')
        for token in ('{SNIPPET:999999:gone}', f'{{SNIPPET:{private.pk}:x}}'):
            with self.subTest(token):
                self.assertEqual(self._starter(token), token)

    def test_shared_snippet_of_another_helper(self):
        shared = self._snippet(owner=self.other_user, is_shared=True)
        self.assertEqual(snippet_token(shared, self.user), f'{{SNIPPET:{shared.pk}:temp cleanup (bob)}}')
        self.assertEqual(self._starter(snippet_token(shared, self.user)), 'EmptyTemp:')

    def test_a_name_with_braces_gives_a_working_token(self):
        snippet = self._snippet(name='a {b} c')
        self.assertEqual(self._starter(snippet_token(snippet, self.user)), 'EmptyTemp:')

    def test_picker_offers_own_and_selected_shared_snippets(self):
        self._snippet(name='own')
        self._snippet(name='other shared', owner=self.other_user, is_shared=True)
        for name, shared in (('picked', True), ('picked but unshared', False)):
            self._snippet(name=name, owner=self.other_user, is_shared=shared).analyzer_users.add(self.user)
        self.assertEqual([choice['label'] for choice in starter_snippet_choices(self.user)], ['own', 'picked (bob)'])

    def test_profile_edits_the_placeholder_not_the_content(self):
        snippet = self._snippet(content='CONTENT')
        self.client.post(reverse('profile'), {'analyzer_fixlist_template': f'{{SNIPPET:{snippet.pk}:old name}}'})
        page = self.client.get(reverse('profile'))
        self.assertEqual(page.context['analyzer_fixlist_template'], snippet_token(snippet, self.user))
        self.assertNotContains(page, 'CONTENT')

    def test_saving_an_unknown_snippet_warns(self):
        response = self.client.post(reverse('profile'), {'analyzer_fixlist_template': '{SNIPPET:999999:gone}'})
        self.assertIn('{SNIPPET:999999:gone}', ' '.join(str(m) for m in get_messages(response.wsgi_request)))
