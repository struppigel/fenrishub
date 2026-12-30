import json

from django.contrib.auth.models import User
from django.test import SimpleTestCase, TestCase
from django.urls import reverse

from .. import regex_engine
from ..account_advice import CATALOG, account_advice_for
from ..analyzer import analyze_log_text, invalidate_rule_buckets_cache
from ..models import UploadedLog

SID = r'S-1-5-21-1234-5678-9012-1001'

STEAM = r'Steam (HKLM-x32\...\Steam) (Version: 2.10.91.91 - Valve Corporation)'
DISCORD = rf'Discord (HKU\{SID}\...\Discord) (Version: 1.0.9175 - Discord Inc.)'
CHROME = r'Google Chrome (HKLM\...\Google Chrome) (Version: 131.0.6778.140 - Google LLC)'
WHATSAPP = (r'WhatsApp -> C:\Program Files\WindowsApps\5319275A.WhatsAppDesktop_2.2449.6.0_x64__cv1g1gvanyjgm'
            r' [2024-12-17] (WhatsApp Inc.)')
INSTAGRAM = (r'Instagram -> C:\Program Files\WindowsApps\Facebook.InstagramBeta_428.0.0.0_x64__8xx8rvfyw5nnt'
             r' [2024-12-01] (Instagram)')
METAMASK = (r'CHR Extension: (MetaMask) - C:\Users\Bob\AppData\Local\Google\Chrome\User Data\Default'
            r'\Extensions\nkbihfbeogaeaoehlefnkodbefgpgknn [2024-11-30]')
# The name FRST shows can be localised or empty; the ID still identifies it.
METAMASK_BY_ID = (r'Edge Extension: (Something) - C:\Users\Bob\AppData\Local\Microsoft\Edge\User Data\Default'
                  r'\Extensions\ejbalbakoplchlghecdalmeeeajnimhm [2024-11-30]')
METAMASK_FIREFOX = (r'FF Extension: (MetaMask) - C:\Users\Bob\AppData\Roaming\Mozilla\Firefox\Profiles'
                    r'\abc.default-release\Extensions\webextension@metamask.io.xpi [2024-10-01]')
PORTABLE_TELEGRAM = (rf'HKU\{SID}\...\Run: [Telegram Desktop] => C:\Users\Bob\Downloads\Telegram\Telegram.exe'
                     r' [123456 2024-01-01] (Telegram FZ-LLC -> Telegram Messenger Inc)')
EXODUS_TASK = (r'Task: {01234567-89AB-CDEF-0123-456789ABCDEF} - System32\Tasks\Exodus => '
               r'C:\Users\Bob\AppData\Local\exodus\Exodus.exe [2024-01-01] (Exodus Movement Inc)')


def _program(name, company='Some Company'):
    return rf'{name} (HKLM\...\{name}) (Version: 1.0 - {company})'


def _advice(*lines, log_type='FRST&Addition'):
    return account_advice_for(analyze_log_text('\n'.join(lines), log_type=log_type))


def _keys(advice):
    """Keys of the sections an app in the log brought up. The Google section is
    in every reply, so it counts here only when one of its apps was found."""
    return [section['key'] for section in advice['sections'] if section['found']]


class AccountAdviceTests(TestCase):
    def setUp(self):
        invalidate_rule_buckets_cache()

    def test_installed_programs_packages_and_extensions_bring_up_their_sections(self):
        advice = _advice(STEAM, DISCORD, WHATSAPP, METAMASK)
        self.assertEqual(_keys(advice), ['crypto', 'discord', 'whatsapp', 'steam'])
        self.assertIn('**Steam**\n\n* Deauthorize all other devices', advice['text'])
        self.assertIn('**Crypto wallets (MetaMask)**', advice['text'])

    def test_sections_are_separated_by_one_blank_line(self):
        text = _advice(STEAM, DISCORD)['text']
        self.assertTrue(text.startswith('**Google / Gmail**\n\n* '))
        self.assertIn('\n\n**Discord**\n\n* ', text)
        self.assertIn('\n\n**Steam**\n\n* ', text)
        self.assertNotIn('\n\n\n', text)

    def test_found_names_are_listed_in_catalog_order_once(self):
        advice = _advice(METAMASK, METAMASK_FIREFOX, METAMASK_BY_ID, EXODUS_TASK)
        self.assertEqual([section['key'] for section in advice['sections']], ['google', 'crypto'])
        crypto = advice['sections'][1]
        self.assertEqual(crypto['found'], ['Exodus', 'MetaMask'])
        self.assertEqual(crypto['title'], '**Crypto wallets (Exodus, MetaMask)**')

    def test_extension_found_by_its_id(self):
        self.assertEqual(_keys(_advice(METAMASK_BY_ID)), ['crypto'])

    def test_firefox_extension_found_by_its_xpi_name(self):
        self.assertEqual(_keys(_advice(METAMASK_FIREFOX)), ['crypto'])

    def test_portable_apps_found_by_their_path(self):
        self.assertEqual(_keys(_advice(PORTABLE_TELEGRAM)), ['telegram'])
        self.assertEqual(_keys(_advice(EXODUS_TASK)), ['crypto'])

    def test_instagram_package_is_not_facebook(self):
        advice = _advice(INSTAGRAM)
        self.assertEqual(_keys(advice), ['instagram'])
        self.assertIn('**Recovery codes**', advice['text'])

    def test_google_and_microsoft(self):
        onedrive = rf'Microsoft OneDrive (HKU\{SID}\...\OneDriveSetup.exe) (Version: 24.226 - Microsoft Corporation)'
        advice = _advice(CHROME, onedrive)
        self.assertEqual(_keys(advice), ['google', 'microsoft'])
        for step in ('passkey', '**Disable forwarding**', '**Trash**'):
            self.assertIn(step, advice['text'])

    def test_no_apps_script_steps(self):
        # Reddit removes posts with these steps as dangerous.
        self.assertNotIn('script.google.com', _advice(CHROME)['text'])

    def test_samsung_account_apps(self):
        package = (r'Samsung Flow -> C:\Program Files\WindowsApps'
                   r'\SAMSUNGELECTRONICSCoLtd.SamsungFlux_4.9.0.0_x64__wyx1vj98g3asy [2024-12-01] (Samsung)')
        for line in (_program('Samsung Notes', 'Samsung Electronics Co., Ltd.'), package):
            with self.subTest(line=line):
                self.assertEqual(_keys(_advice(line)), ['samsung'])

    def test_google_section_is_always_there(self):
        advice = _advice(_program('7-Zip 24.08 (x64)'), 'random line')
        self.assertEqual(advice['sections'], [{'key': 'google', 'title': '**Google / Gmail**', 'found': []}])
        self.assertTrue(advice['text'].startswith('**Google / Gmail**\n\n* '))

    def test_google_section_appears_once_when_chrome_is_found(self):
        advice = _advice(CHROME)
        self.assertEqual([section['key'] for section in advice['sections']], ['google'])
        self.assertEqual(advice['sections'][0]['found'], ['Google Chrome'])
        self.assertEqual(advice['text'].count('**Google / Gmail**'), 1)

    def test_lookalike_names_do_not_match(self):
        for name in ('Signal Hound Spike', 'Line 6 Helix', 'Steam Cleaner', 'Opera Mail', 'KeePassXC',
                     'Elementary OS Tools', 'Discordia Viewer', 'Telegraph Client', 'Origin Pro 2024',
                     'Session Manager', 'Boxcryptor', 'Python Launcher', 'Samsung Magician', 'Quick Share'):
            with self.subTest(name=name):
                keys = _keys(_advice(_program(name)))
                if name == 'KeePassXC':
                    self.assertEqual(keys, ['keepass'])
                elif name == 'Opera Mail':
                    self.assertEqual(keys, ['mail_client'])
                else:
                    self.assertEqual(keys, [])

    def test_frst_and_addition_types_only(self):
        for log_type in ('FRST', 'Addition', 'FRST&Addition'):
            with self.subTest(log_type=log_type):
                self.assertEqual(_keys(_advice(STEAM, log_type=log_type)), ['steam'])
        for log_type in ('Spor', 'Unknown', 'Fixlog'):
            with self.subTest(log_type=log_type):
                self.assertIsNone(_advice(STEAM, log_type=log_type))

    def test_no_payload(self):
        self.assertIsNone(account_advice_for(None))
        self.assertIsNone(account_advice_for({'lines': []}))


class AccountAdviceCatalogTests(SimpleTestCase):
    def test_keys_are_unique(self):
        keys = [entry.key for entry in CATALOG]
        self.assertEqual(len(keys), len(set(keys)))

    def test_only_google_is_always_shown(self):
        always = [entry for entry in CATALOG if entry.always]
        self.assertEqual([entry.key for entry in always], ['google'])
        # Such a title cannot list the apps found: there may be none.
        self.assertNotIn('{found}', always[0].title)

    def test_every_entry_has_apps_and_every_app_a_detector(self):
        for entry in CATALOG:
            with self.subTest(entry=entry.key):
                self.assertTrue(entry.apps)
                for name, app in entry.apps.items():
                    self.assertTrue(app.programs or app.extensions or app.ids or app.paths, name)

    def test_every_pattern_compiles_with_re2(self):
        for entry in CATALOG:
            for name, app in entry.apps.items():
                for pattern in (app.programs, app.extensions, app.paths):
                    if not pattern:
                        continue
                    with self.subTest(entry=entry.key, app=name, pattern=pattern):
                        self.assertIsNotNone(regex_engine.compile(pattern, ignore_case=True))
                        if regex_engine.RE2_AVAILABLE:
                            self.assertIsNone(regex_engine.re2_error(pattern))

    def test_extension_ids_look_like_chromium_ids(self):
        for entry in CATALOG:
            for name, app in entry.apps.items():
                for extension_id in app.ids:
                    with self.subTest(app=name, extension_id=extension_id):
                        self.assertRegex(extension_id, r'^[a-p]{32}$')

    def test_text_style(self):
        for entry in CATALOG:
            with self.subTest(entry=entry.key):
                text = f'{entry.title}\n{entry.text}'
                self.assertNotIn('\u2014', text)
                self.assertNotIn('\u2013', text)
                self.assertNotIn('http://', text)
                self.assertTrue(entry.title.startswith('**') and entry.title.endswith('**'))
                self.assertTrue(any(line.startswith('* ') for line in entry.text.splitlines()))


class AccountAdviceApiTests(TestCase):
    CONTENT = '\n'.join(['Scan result of Farbar Recovery Scan Tool (FRST)', STEAM, DISCORD])

    def setUp(self):
        invalidate_rule_buckets_cache()
        User.objects.create_user(username='analyzer', password='pw')
        self.client.login(username='analyzer', password='pw')
        self.log = UploadedLog.objects.create(
            forum_username='forum_user', original_filename='FRST.txt',
            content=self.CONTENT, log_type='FRST&Addition',
        )

    def test_analyze_api_serves_account_advice(self):
        response = self.client.post(
            reverse('analyze_log_api'),
            data=json.dumps({'log': self.CONTENT, 'upload_id': self.log.upload_id}),
            content_type='application/json',
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(_keys(response.json()['account_advice']), ['discord', 'steam'])

    def test_cached_analysis_api_serves_account_advice(self):
        self.log.recalculate_analysis_stats()
        response = self.client.get(reverse('uploaded_log_cached_analysis_api', args=[self.log.upload_id]))
        payload = response.json()
        self.assertTrue(payload['has_cache'])
        self.assertEqual(_keys(payload['payload']['account_advice']), ['discord', 'steam'])

    def test_account_advice_is_not_stored_with_the_analysis(self):
        self.log.recalculate_analysis_stats()
        self.client.get(reverse('uploaded_log_cached_analysis_api', args=[self.log.upload_id]))
        self.assertNotIn('account_advice', self.log.cached_analyses.first().payload)
