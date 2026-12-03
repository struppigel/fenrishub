"""A Spor root certificate line and the files signed with a certificate of
the same thumbprint ('certificate' links, spor_source._cert_links): within
the Spor log and for the FRST lines of the same files."""

from unittest import mock

from django.test import SimpleTestCase, TestCase
from django.urls import reverse

from .. import centralbox
from ..correlations.entries import INFO_MATCHES, MATCH_CERTIFICATE, MATCH_NOTES, MATCH_SIGNED, entry_status
from ..correlations.spor_self import compute, self_links
from ..models import InfectionCase, InfectionCaseLog, UploadedLogFileHash
from .factories import make_uploaded_log, make_user
from .test_case_correlations import cache_analysis

ROOT_THUMB = 'AB' * 20
OTHER_THUMB = 'CD' * 20
MINER = 'C:\\Windows\\SysWOW64\\CompatTelRunner.exe'
TOOL = 'C:\\Program Files\\Tool\\tool.exe'
ROOT_TEXT = (f'CN=Microsoft Windows, O=Microsoft Windows, C=US => thumbprint {ROOT_THUMB}; '
             'valid 2023-02-26 to 2026-02-25 <==== !custom-root')

SPOR = '\n'.join([
    '==================== Spor 0.12.0 - forensic triage log =============================================',
    'Created:   2026-11-29 07:49:03 UTC (local time 02:49, UTC-05:00)',
    '',
    '==================== SUMMARY - flagged items; details in the sections below ========================',
    f'2026-04-27 22:39:59 [Defender] root certificate (machine): {ROOT_TEXT}',
    '',
    '==================== DEFENDER - detections, setting changes, cloud lookups (MPLog), cleared event logs ====',
    "--- Root certificates added (not Windows' own) ---",
    '(line: added [store] subject => details <==== flags)',
    '',
    f'2026-04-27 22:39:59 [machine] {ROOT_TEXT}',
    '',
    '==================== FILES - SHA256, signature and version of the files as they are on disk now ====',
    f'{MINER} => {"42" * 32}, signature valid; signer Microsoft Windows; thumbprint {ROOT_THUMB}',
    f'{TOOL} => {"43" * 32}, signature valid; signer Tool Inc.; thumbprint {OTHER_THUMB}',
    '',
    '==================== End of log. Scan took 9.9 s ====',
])
LINES = SPOR.split('\n')
# The same log with a Defender detection of the signed file.
DETECTED = SPOR.replace(
    "--- Root certificates added (not Windows' own) ---",
    '--- Defender events (newest first) ---\n'
    '(line: time [event] what <==== flags)\n'
    f'2026-11-14 07:22:00 [1117] Defender action taken: Trojan:Win32/Malgent!MSR => {MINER}; action Quarantine\n'
    '\n'
    "--- Root certificates added (not Windows' own) ---",
)
MINER_LINE = ('FirewallRules: [{B9C239BF-4783-4D69-939C-AD2918E4CC74}] => (Allow) '
              'C:\\WINDOWS\\SysWOW64\\CompatTelRunner.exe (Microsoft Windows -> Microsoft Corporation)')


def no_of(prefix):
    return next(no for no, text in enumerate(LINES, start=1) if text.startswith(prefix))


SUMMARY_NO = no_of('2026-04-27 22:39:59 [Defender]')
ROOT_NO = no_of('2026-04-27 22:39:59 [machine]')
MINER_NO = no_of(MINER)
TOOL_NO = no_of(TOOL)


def linked(links, no):
    return {entry['line_no']: entry.get('match') for entry in links.get(str(no), ())}


class SporCertificateLinkTests(SimpleTestCase):
    def setUp(self):
        self.links = self_links('spor-cert', SPOR)

    def test_the_root_lines_and_the_file_signed_with_it_link_both_ways(self):
        self.assertEqual(linked(self.links, MINER_NO),
                         {SUMMARY_NO: MATCH_CERTIFICATE, ROOT_NO: MATCH_CERTIFICATE})
        for no in (SUMMARY_NO, ROOT_NO):
            self.assertEqual(linked(self.links, no).get(MINER_NO), MATCH_SIGNED)
        (miner,) = [entry for entry in self.links[str(ROOT_NO)] if entry['line_no'] == MINER_NO]
        self.assertEqual(miner['other_path'], MINER)

    def test_every_root_flag_links(self):
        # Spor writes !fake-root for a root named like Windows' own (this one), !root-cert for one added in the window
        for flag in ('!fake-root', '!root-cert'):
            with self.subTest(flag=flag):
                links = self_links('spor-cert', SPOR.replace('!custom-root', flag))
                self.assertEqual(linked(links, MINER_NO), {SUMMARY_NO: MATCH_CERTIFICATE, ROOT_NO: MATCH_CERTIFICATE})

    def test_a_file_with_another_thumbprint_is_not_linked(self):
        self.assertEqual(linked(self.links, TOOL_NO), {})
        self.assertNotIn(TOOL_NO, linked(self.links, ROOT_NO))

    def test_the_root_informs_the_file_and_the_file_rates_the_root(self):
        self.assertIn(MATCH_CERTIFICATE, INFO_MATCHES)
        self.assertNotIn(MATCH_SIGNED, INFO_MATCHES)
        self.assertEqual(MATCH_NOTES[MATCH_CERTIFICATE], 'same certificate thumbprint')
        self.assertEqual(MATCH_NOTES[MATCH_SIGNED], 'file signed with this certificate')
        self.assertEqual(entry_status({'match': MATCH_CERTIFICATE, 'severity': 'b'}), '')
        self.assertEqual(entry_status({'match': MATCH_SIGNED, 'severity': 'b'}), 'B')

    def test_a_detected_signed_file_makes_the_root_malicious(self):
        lines = DETECTED.split('\n')
        line_of = lambda prefix: next(no for no, text in enumerate(lines, start=1) if text.startswith(prefix))
        detection = next(no for no, text in enumerate(lines, start=1) if '[1117]' in text)
        summary, root = line_of('2026-04-27 22:39:59 [Defender]'), line_of('2026-04-27 22:39:59 [machine]')
        links = compute('spor-cert', DETECTED)
        self.assertEqual((links.codes[str(summary)], links.codes[str(root)]), ('B', 'B'))
        self.assertEqual({entry['line_no']: entry['match'] for entry in links.entries(root)}[detection], MATCH_SIGNED)

    def test_a_root_alone_gives_the_signed_file_no_status(self):
        # A custom root is a hint: the file it signed gets a marker, no status.
        self.assertEqual(compute('spor-cert', SPOR).codes[str(MINER_NO)], 'm')

    def test_the_signed_files_hash_colours_the_root(self):
        # The log page colours a line by the centralbox verdicts of these hashes.
        hashes = compute('spor-cert', SPOR).rating_hashes()
        self.assertEqual((hashes[str(ROOT_NO)], hashes[str(SUMMARY_NO)]), ({'42' * 32}, {'42' * 32}))


class FrstCertificateLinkTests(TestCase):
    def test_an_frst_line_of_the_signed_file_gets_the_root_certificate(self):
        user = make_user()
        self.client.force_login(user)
        case = InfectionCase.objects.create(owner=user, username='bob', auto_assign_new_items=False)
        frst = make_uploaded_log('frst-cert', log_type='Addition', forum_username='nobody',
                                 content='\n'.join(['Additional scan result of Farbar Recovery Scan Tool', MINER_LINE]))
        cache_analysis(frst, [MINER_LINE])
        spor = make_uploaded_log('spor-cert', log_type='Spor', content=SPOR, forum_username='nobody')
        UploadedLogFileHash.rebuild_for(spor)
        for upload in (frst, spor):
            InfectionCaseLog.objects.create(case=case, uploaded_log=upload)
        with mock.patch.object(centralbox, '_http_get'), mock.patch.object(centralbox, '_request'):
            body = self.client.get(reverse('case_correlations_api'), {'upload_id': 'frst-cert'}).json()
        found = {(entry['line_no'], entry.get('match')) for entry in body['correlations'][MINER_LINE]}
        self.assertLessEqual({(SUMMARY_NO, MATCH_CERTIFICATE), (ROOT_NO, MATCH_CERTIFICATE)}, found)
