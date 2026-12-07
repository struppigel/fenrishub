"""DIRTYBULK in a Spor 0.19.0 log and its FRST log: PUMPBENCH's svchost
service x+6 digits with the ServiceDll System32\\x+6 digits.dat (Spor's
!disguised-pe), printui.exe side-loading from the lookalike "C:\\Windows \\System32"
(a folder name with a trailing space) and Autodetect's DirtyBulk rows.

A .dat directly in System32 is a file of its own, not a Windows binary: its
lines link up (SUMMARY, PERSISTENCE, PREFETCH loaded:, FILES), FRST's service
line finds Spor's, and svchost.exe on the same lines is never the flagged file."""

from unittest import mock

from django.test import SimpleTestCase, TestCase
from django.urls import reverse

from .. import centralbox
from ..correlation_keys import is_host_program, is_windows_binary
from ..correlations.entries import evidence_severity
from ..correlations.spor_self import self_links
from ..file_hashes import extract_file_hashes, normalized_path
from ..models import InfectionCase, InfectionCaseLog, UploadedLogFileHash
from .factories import make_uploaded_log, make_user
from .test_correlation_sources import cache_parsed

DAT = 'C:\\Windows\\System32\\x135682.dat'
SVCHOST = 'C:\\Windows\\System32\\svchost.exe'
CONSOLE_ZERO = 'C:\\Windows\\System32\\console_zero.exe'
PRINTUI = 'C:\\Windows \\System32\\printui.exe'
PRINTUI_DLL = 'C:\\Windows \\System32\\printui.dll'

SPOR = '\n'.join([
    '==================== Spor 0.19.0 - forensic triage log ==============================================',
    'Created:   2026-12-05 12:00:00 UTC (local time 13:00, UTC+01:00)',
    'Users:     anna',
    'Times:     UTC, except created and modified in FILES (local time of this PC, as FRST shows them)',
    '',
    '==================== SUMMARY - flagged items; details in the sections below ========================',
    '(line: time [from] item [status] => details <==== flags)',
    '',
    f'2026-12-01 10:00:00 [Persistence] service x135682 (auto): {DAT} (svchost DLL) [unsigned] <==== !disguised-pe !unsigned',
    f'2026-12-01 10:00:00 [Persistence] service installed: x135682: {SVCHOST}, dll {DAT} [unsigned] !disguised-pe'
    ' <==== !unsigned !disguised-pe',
    f'2026-12-01 09:58:00 [Prefetch] {PRINTUI} <==== !deceptive-name',
    f'[Autodetect] service x135682 => DirtyBulk: PUMPBENCH backdoor service <==== !known-malware',
    '',
    '==================== TIMELINE - last 30 days, oldest first =========================================',
    '(line: time [sources] file or event [status] => details <==== flags)',
    '',
    f'2026-12-01 09:58:00 [PF] {PRINTUI} => ran 1 time <==== !deceptive-name',
    f'2026-12-01 10:00:00 [SVC] {DAT} [unsigned] => service x135682 (auto) changed <==== !disguised-pe',
    '',
    '==================== PREFETCH - programs run and the files they loaded =============================',
    '',
    f'2026-12-01 09:58:00 [PRINTUI.EXE-1A2B3C4D] {PRINTUI} => ran 1 time <==== !deceptive-name',
    f'    loaded: {PRINTUI_DLL} [unsigned]',
    f'    loaded: {DAT} [unsigned]',
    '',
    '==================== PERSISTENCE - Run keys, services, scheduled tasks, Startup folders, WMI, with times ====',
    '--- Services and drivers, except programs in trusted locations with a valid signature (by anyone) and no flag ---',
    '(line: time [kind] service => program [status], start <==== flags)',
    '',
    f'2026-12-01 10:00:00 [service] x135682 => {DAT} (svchost DLL) [unsigned], start auto <==== !disguised-pe !unsigned',
    f'    dll: {DAT} [unsigned] <==== !disguised-pe !unsigned',
    '',
    '--- Services installed in the last 30 days (System event 7045), except signed programs in trusted locations ---',
    '(line: time [kind] service => program [status], account <==== flags)',
    '',
    f'2026-12-01 10:00:00 [service] x135682 => {SVCHOST}, account LocalSystem',
    f'    dll: {DAT} [unsigned] <==== !disguised-pe',
    '',
    '--- Scheduled tasks, except Microsoft tasks that run trusted programs ---',
    '(line: created [kind] task => program [status], changed; arguments <==== flags)',
    '',
    f'2026-12-01 10:01:00 [task] \\console_zero => {CONSOLE_ZERO} [unsigned] <==== !unsigned',
    '',
    '==================== FILES - SHA256, signature and version of the files as they are on disk now ====',
    '',
    f'{DAT} => {"d1" * 32}, signature unsigned; md5 {"d2" * 16}; size 4096',
    f'{SVCHOST} => {"e1" * 32}, signature valid; signer Microsoft Windows',
    f'{PRINTUI} => {"f1" * 32}, signature valid; signer Microsoft Windows',
    f'{PRINTUI_DLL} => {"f2" * 32}, signature unsigned',
    f'{CONSOLE_ZERO} => {"c1" * 32}, signature unsigned',
    '',
    '==================== LEGEND ========================================================================',
    '==================== End of log. Scan took 9.9 s ====',
])
LINES = SPOR.split('\n')


def no_of(prefix, start=0):
    """The number of the first line (after `start`) that starts with `prefix` (stripped)."""
    return next(no for no, text in enumerate(LINES, start=1) if no > start and text.strip().startswith(prefix))


def section(title):
    return no_of('==================== ' + title)


def files_line(path):
    return no_of(path + ' => ', section('FILES'))


def linked(links, no):
    """{other line no: match} of a line's links."""
    return {entry['line_no']: entry.get('match') for entry in links.get(str(no), ())}


class WindowsBinaryTests(SimpleTestCase):
    def test_a_data_file_in_system32_is_no_windows_binary(self):
        self.assertFalse(is_windows_binary(normalized_path(DAT)))
        self.assertFalse(is_host_program(normalized_path(DAT)))
        self.assertFalse(is_windows_binary('c:\\windows\\syswow64\\x108588.dat'))

    def test_windows_programs_and_libraries_are(self):
        for path in (SVCHOST, 'C:\\Windows\\System32\\printui.dll', 'C:\\Windows\\SysWOW64\\shell32.dll',
                     'C:\\Windows\\System32\\desk.cpl', 'C:\\Windows\\System32\\ksproxy.ax'):
            self.assertTrue(is_windows_binary(normalized_path(path)), path)
        self.assertTrue(is_windows_binary('c:\\windows\\microsoft.net\\framework64\\v4.0.30319\\msbuild.exe'))

    def test_windows_scripts_and_snap_ins_still_are(self):
        # A command line that runs them (cscript slmgr.vbs, mmc eventvwr.msc) is not about them.
        for name in ('slmgr.vbs', 'eventvwr.msc', 'winrm.cmd', 'locale.nls'):
            self.assertTrue(is_windows_binary('c:\\windows\\system32\\' + name), name)

    def test_not_below_system32_and_not_drivers(self):
        self.assertFalse(is_windows_binary('c:\\windows\\system32\\healthcheck\\node.exe'))
        self.assertFalse(is_windows_binary('c:\\windows\\system32\\drivers\\evil.sys'))
        self.assertFalse(is_windows_binary('c:\\windows\\system32\\evil.sys'))

    def test_the_lookalike_system32_keeps_its_space(self):
        self.assertNotEqual(normalized_path(PRINTUI), normalized_path('C:\\Windows\\System32\\printui.exe'))
        self.assertFalse(is_host_program(normalized_path(PRINTUI)))


class FlagTests(SimpleTestCase):
    def test_disguised_pe_alone_rates_w(self):
        # flag_tier('!disguised-pe') == 'strong' is a row of test_spor_v4.FlagTierTests.TIERS.
        self.assertEqual(evidence_severity(['!disguised-pe'], ''), 'w')


class SelfLinkTests(SimpleTestCase):
    def setUp(self):
        self.links = self_links('spor', SPOR)

    def test_the_service_dll_links_its_lines(self):
        dat = files_line(DAT)
        service = no_of('2026-12-01 10:00:00 [service] x135682 => ' + DAT, section('PERSISTENCE'))
        summary = no_of('2026-12-01 10:00:00 [Persistence] service x135682 (auto)')
        loaded = no_of('loaded: ' + DAT, section('PREFETCH'))
        for no in (service, summary, loaded):
            self.assertIn(dat, linked(self.links, no), no)
        self.assertIn(service, linked(self.links, dat))
        self.assertIn(loaded, linked(self.links, dat))

    def test_the_7045_line_links_by_its_dll_not_by_svchost(self):
        install = no_of('2026-12-01 10:00:00 [service] x135682 => ' + SVCHOST, section('PERSISTENCE'))
        links = linked(self.links, install)
        self.assertEqual(links[files_line(SVCHOST)], 'host')   # Windows' host: a link without a rating
        # The DLL is the row's dll: line: that one links the .dat as a file, not as a host.
        dll_line = no_of('dll: ' + DAT, install)
        self.assertIn(files_line(DAT), linked(self.links, dll_line))
        self.assertNotEqual(linked(self.links, dll_line)[files_line(DAT)], 'host')

    def test_the_lookalike_printui_links_its_lines(self):
        printui = files_line(PRINTUI)
        for no in (no_of('2026-12-01 09:58:00 [PF] ' + PRINTUI), no_of('2026-12-01 09:58:00 [Prefetch] ' + PRINTUI)):
            self.assertIn(printui, linked(self.links, no), no)
        self.assertNotIn(no_of('2026-12-01 09:58:00 [PF] ' + PRINTUI), linked(self.links, files_line(SVCHOST)))


class FileHashTests(SimpleTestCase):
    def test_the_flagged_dll_is_looked_up_not_svchost(self):
        auto = {row.path: row.auto for row in extract_file_hashes('Spor', SPOR)}
        self.assertTrue(auto[DAT])
        self.assertTrue(auto[CONSOLE_ZERO])
        self.assertTrue(auto[PRINTUI])   # !deceptive-name: the lookalike copy
        self.assertFalse(auto[SVCHOST])

    def test_a_windows_binary_that_is_the_finding_stays_flagged(self):
        sethc = 'C:\\Windows\\System32\\sethc.exe'
        debugger = 'C:\\Users\\anna\\AppData\\Roaming\\x.exe'
        log = '\n'.join([
            '==================== Spor 0.19.0 - forensic triage log ==============================================',
            '',
            '==================== SUMMARY - flagged items; details in the sections below ========================',
            '',
            f'2026-12-01 10:00:00 [Persistence] IFEO sethc.exe: {sethc} => debugger {debugger} <==== !suspicious',
            '',
            '==================== FILES - SHA256, signature and version of the files as they are on disk now ====',
            '',
            f'{sethc} => {"a1" * 32}, signature valid; signer Microsoft Windows',
            f'{debugger} => {"a2" * 32}, signature unsigned',
            '',
            '==================== End of log. Scan took 1.0 s ====',
        ])
        auto = {row.path: row.auto for row in extract_file_hashes('Spor', log)}
        self.assertTrue(auto[sethc])   # not a command-line host: the line is about it
        self.assertTrue(auto[debugger])


class FrstLinkTests(TestCase):
    """FRST's service line of the .dat ServiceDll finds Spor's service lines by
    path and by the service's name."""

    def setUp(self):
        self.service = f'R2 x135682; {DAT} [4096 2026-12-01] () [File not signed]'
        self.task = ('Task: {12345678-1234-1234-1234-123456789012} - System32\\Tasks\\console_zero =>'
                     f' {CONSOLE_ZERO} [1 2026-12-01] () [File not signed]')
        lines = [self.service, self.task]
        user = make_user()
        self.client.force_login(user)
        case = InfectionCase.objects.create(owner=user, username='anna', auto_assign_new_items=False)
        frst = make_uploaded_log('frst-dirtybulk', log_type='FRST&Addition', forum_username='nobody',
                                 content='\n'.join(['Scan result of Farbar Recovery Scan Tool (FRST)'] + lines))
        cache_parsed(frst, lines)
        spor = make_uploaded_log('spor-dirtybulk', log_type='Spor', content=SPOR, forum_username='nobody')
        UploadedLogFileHash.rebuild_for(spor)
        for upload in (frst, spor):
            InfectionCaseLog.objects.create(case=case, uploaded_log=upload)

    def get(self):
        with mock.patch.object(centralbox, '_http_get') as http, mock.patch.object(centralbox, '_request') as request:
            body = self.client.get(reverse('case_correlations_api'), {'upload_id': 'frst-dirtybulk'}).json()
        http.assert_not_called()
        request.assert_not_called()
        return body['correlations']

    def spor(self, entries):
        return [entry for entry in entries if entry['upload_id'] == 'spor-dirtybulk' and entry['kind'] == 'mention']

    def test_the_service_finds_spors_lines(self):
        found = self.spor(self.get()[self.service])
        by_path = [entry for entry in found if 'match' not in entry]
        by_name = [entry for entry in found if entry.get('match') == 'service']
        # By its path: every line about the .dat (the registry row, the 7045 dll: line, PREFETCH, SUMMARY).
        self.assertEqual({entry['file'] for entry in by_path}, {'x135682.dat'})
        self.assertEqual({entry['role'] for entry in by_path if entry['section'] == 'PERSISTENCE'}, {'target', 'dll'})
        self.assertIn('loaded', {entry['role'] for entry in by_path})
        # By the service's name: the 7045 row, whose program is svchost.exe.
        self.assertEqual({entry['file'] for entry in by_name}, {'svchost.exe'})
        self.assertTrue(all(entry['severity'] == 'w' for entry in by_path if entry['flags']), by_path)

    def test_the_task_finds_spors_task(self):
        found = self.spor(self.get()[self.task])
        self.assertTrue(any(entry['section'] == 'PERSISTENCE' and entry['file'] == 'console_zero.exe' for entry in found),
                        found)
