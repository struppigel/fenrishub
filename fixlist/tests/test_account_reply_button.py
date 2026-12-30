"""The log page's "copy secure accounts" button: the helper's {ACCOUNT_ADVICE} speech filled for the log."""

from unittest import mock

from django.test import RequestFactory, SimpleTestCase, TestCase
from django.urls import reverse

from ..account_advice import fill_account_advice
from ..analyzer import invalidate_rule_buckets_cache
from ..models import Speech, UploadedLog
from ..views.speeches import account_speech_for, fill_speech
from .test_account_advice import DISCORD, METAMASK, PORTABLE_TELEGRAM, STEAM
from .uploaded_log_shared_setup import UploadedLogSharedSetupMixin

BUTTON = '>copy secure accounts<'
FRST = 'Scan result of Farbar Recovery Scan Tool (FRST)'
ADDITION = 'Additional scan result of Farbar Recovery Scan Tool'


class FillAccountAdviceTests(SimpleTestCase):
    """The same cases as test_speech_placeholders.html has for fillAccountAdvice."""

    def test_token_becomes_the_sections(self):
        self.assertEqual(
            fill_account_advice('Intro\n\n{ACCOUNT_ADVICE}\n\n**Finally**', '**Steam**\n\n* Deauthorize'),
            'Intro\n\n**Steam**\n\n* Deauthorize\n\n**Finally**',
        )

    def test_token_line_goes_when_nothing_fits(self):
        for text, expected in (
            ('Intro\n\n{ACCOUNT_ADVICE}\n\n**Finally**', 'Intro\n\n**Finally**'),
            ('Intro\n\n{ACCOUNT_ADVICE}', 'Intro\n'),
            ('see: {ACCOUNT_ADVICE}.', 'see: .'),
        ):
            with self.subTest(text):
                self.assertEqual(fill_account_advice(text, ''), expected)


class AccountReplyButtonTests(UploadedLogSharedSetupMixin, TestCase):

    def setUp(self):
        super().setUp()
        invalidate_rule_buckets_cache()
        self.client.login(username='alice', password='password123')

    def _speech(self, owner=None, name='secure accounts', content='Intro\n\n{ACCOUNT_ADVICE}', **fields):
        return Speech.objects.create(owner=owner or self.user, name=name, content=content, **fields)

    def _log(self, *lines, headers=(FRST, ADDITION), forum_username='forum user'):
        log = UploadedLog.objects.create(
            upload_id='quiet-river', forum_username=forum_username, content='\n'.join([*headers, *lines]),
        )
        log.recalculate_log_type()
        return log

    def _get(self, log):
        return self.client.get(reverse('view_uploaded_log', args=[log.upload_id]))

    def _text(self, log):
        response = self._get(log)
        self.assertContains(response, BUTTON)
        self.assertContains(response, 'id="accountReply"')
        return response.context['account_reply']['text']

    def test_copies_the_speech_filled_for_the_log(self):
        self._speech()
        text = self._text(self._log(STEAM, DISCORD))
        self.assertTrue(text.startswith('Intro\n\n**Google / Gmail**\n\n* '))
        self.assertIn('\n\n**Discord**\n\n* ', text)
        self.assertIn('\n\n**Steam**\n\n* ', text)
        self.assertNotIn('{ACCOUNT_ADVICE}', text)

    def test_same_text_before_and_after_the_analysis_is_stored(self):
        self._speech()
        log = self._log(STEAM, METAMASK, PORTABLE_TELEGRAM)
        with mock.patch('fixlist.views.uploads.schedule_cached_analysis_refresh'):
            before = self._text(log)
        log.recalculate_analysis_stats()
        self.assertTrue(log.cached_analyses.exists())
        with mock.patch('fixlist.views.uploads.parsed_lines', side_effect=AssertionError('parsed again')):
            self.assertEqual(self._text(log), before)
        for title in ('**Steam**', 'MetaMask', 'Telegram'):
            self.assertIn(title, before)

    def test_log_without_known_apps_gets_only_the_google_section(self):
        self._speech(content='Intro\n\n{ACCOUNT_ADVICE}\n\nBye')
        text = self._text(self._log())
        self.assertTrue(text.startswith('Intro\n\n**Google / Gmail**\n\n* '))
        self.assertTrue(text.endswith('\n\nBye'))
        self.assertEqual(text.count('\n\n**'), 1)

    def test_line_breaks_of_a_speech_from_the_web_form(self):
        self._speech(content='Intro\r\n\r\n{ACCOUNT_ADVICE}\r\n\r\nBye')
        self.assertNotIn('\r', self._text(self._log(STEAM)))

    def test_only_on_merged_frst_and_addition_logs(self):
        self._speech()
        for header in (FRST, ADDITION, 'some text'):
            with self.subTest(header):
                log = self._log(STEAM, headers=(header,))
                self.assertNotContains(self._get(log), BUTTON)
                log.delete()

    def test_hidden_without_an_account_speech(self):
        self._speech(content='no token')
        self._speech(owner=self.other_user, name='private')
        self.assertNotContains(self._get(self._log(STEAM)), BUTTON)

    def test_which_speech_is_used(self):
        shared = self._speech(owner=self.other_user, name='a shared', is_shared=True)
        self.assertEqual(account_speech_for(self.user), shared)
        picked = self._speech(owner=self.other_user, name='z picked', is_shared=True)
        picked.analyzer_users.add(self.user)
        self.assertEqual(account_speech_for(self.user), picked)
        self._speech(name='own c')
        own = self._speech(name='own b')
        self.assertEqual(account_speech_for(self.user), own)
        own_picked = self._speech(name='own z')
        own_picked.analyzer_users.add(self.user)
        self.assertEqual(account_speech_for(self.user), own_picked)

    def test_text_cannot_close_the_script_element(self):
        self._speech(content='</script><b>x</b> {ACCOUNT_ADVICE}')
        self.assertNotContains(self._get(self._log(STEAM)), '</script><b>x</b>')

    def test_other_placeholders_are_filled(self):
        request = RequestFactory().get('/')
        request.user = self.user
        base = 'http://testserver/upload/'
        text = '{COUNTER} {USERNAME} {HELPERNAME} {COUNTER} {UPLOADLINK_HELPER} {UPLOADLINK_GENERAL_PREFILLED}'
        self.assertEqual(
            fill_speech(request, text, 'forum user'),
            f'1 forum user alice 2 {base}alice/ {base}?u=forum%20user',
        )
        # Without a forum user the tokens stay visible.
        self.assertEqual(
            fill_speech(request, '{USERNAME} {UPLOADLINK_HELPER_PREFILLED}', ''),
            '{USERNAME} {UPLOADLINK_HELPER_PREFILLED}',
        )
