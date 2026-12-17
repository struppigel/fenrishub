"""Links within a Spor log that the reviewed 0.12 to 0.17 logs of December
2026 showed missing (correlations/spor_source.py: _text_entries and
_defender_event_entries): Defender exclusions (5007, and Spor 0.18.0's folded
SUMMARY line), MPLog records, TIMELINE [DEF] detections, a behavior detection
that names only its process, a detection SUMMARY line without a file,
unpacked extensions, accounts, WMI subscriptions, a service of unknown start
type, TypeLib registrations, Run dialog and address bar entries, PowerShell
histories and a path in parentheses."""

from django.test import SimpleTestCase

from ..correlations.spor_self import self_links, self_status
from .. import spor_log
from ..correlations.spor_source import (
    _ACCOUNT_EVENT_RES, _ACCOUNT_MEMBER_RE, _DEFENDER_PROCESS_RE, _HISTORY_RE, _exclusion_targets, _path_key, _text_entries,
    _text_path, build,
)

LOCAL = 'C:\\Users\\anna\\AppData\\Local'
PAY = LOCAL + '\\Svc\\host.exe'
EXCLUDED = LOCAL + '\\Nvidia\\Data\\36F56F22'
ZEN = LOCAL + '\\Zoom\\zen.exe'
EXT = 'C:\\Users\\anna\\Documents\\Extension\\OverBoard-main'
EXT_ID = 'kbbnlgpgphljefdnffphdheafkhlicpl'
CACHE = LOCAL + '\\Google\\Windows\\Cache\\334A110A\\'
DLL = 'C:\\Users\\anna\\Desktop\\mscorsvc.dll'
LOADER = 'D:\\DoubleLoader\\DoubleLoader.exe'
TYPELIB = 'HKU\\anna\\Software\\Classes\\TypeLib\\{C0529B10-073A-4754-9BB0-72325D80D122}\\1.0\\0\\win64'
ADDIN = LOCAL + '\\Teams\\AddinLoader.dll'
DOCK = 'C:\\Program Files\\HP\\Dock\\Fw.exe'
SVC = LOCAL + '\\Temp\\smkWcFq'
TEAMVIEWER = 'C:\\Program Files\\TeamViewer\\Connections_incoming.txt'
EXCLUSIONS = 'HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\'
GAME = 'C:\\Users\\anna\\Desktop\\Beat.Saber.v1.42.0'
RAR = 'D:\\Downloads\\GAMES\\Generals-Zero-Hour.rar'
MSBUILD = LOCAL + '\\JMicron\\Card Reader Helper\\MSBuild.exe'
ZIP = 'D:\\Downloads\\a b.zip'
POLICY = 'HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Exclusions\\'

SPOR = '\n'.join([
    '==================== Spor 0.18.0 - forensic triage log ==============================================',
    'Created:   2026-12-04 20:31:59 UTC (local time 21:31, UTC+01:00)',
    'Users:     anna',
    'Times:     UTC, except created and modified in FILES (local time of this PC, as FRST shows them)',
    '',
    '==================== SUMMARY - flagged items; details in the sections below ========================',
    '(line: time [from] item [status] => details <==== flags)',
    '',
    f'2026-12-04 03:22:45 [Defender] Defender exclusions added or changed: {PAY} (Paths, Processes, Processes by name,'
    ' Paths (policy)) <==== !defender-tampered',
    '2026-12-04 03:23:00 [Defender] Defender detected: VirTool:Win32/DefenderTamperingRestore => +3 more times since'
    ' 2026-12-04 03:20 <==== !defender-detected',
    f'2026-04-14 10:36:08 [Downloads and opened files] Helium: extension {EXT} (Overboard) => loaded unpacked; id {EXT_ID}'
    ' <==== !unpacked-extension',
    '2026-11-17 20:54:29 [Accounts] account Skodler (admin), password set 2026-11-17 20:54, never signed in'
    ' <==== !account-change',
    f'[Persistence] WMI subscription Dock Filter -> Dock Consumer => runs {DOCK} -trigger <==== !suspicious',
    f'2026-11-17 23:18:32 [Persistence] service smkWcFq (?): {SVC} [gone] <==== !outside-driver-folders',
    f'2026-10-26 12:32:47 [Remote access] TeamViewer: 16 incoming connections ({TEAMVIEWER}) <==== !remote-access',
    '2026-12-04 12:30:48 [ClickFix] PowerShell history [anna] ConsoleHost_history.txt => 2 suspicious lines'
    ' <==== !suspicious',
    '[ClickFix] Explorer address bar [anna] C:\\Games\\Robot Wars <==== !suspicious',
    f'2026-12-01 15:50:09 [Defender] Defender paths exclusions changed (now 2: C:\\Program Files\\Vortex, {GAME})'
    ' <==== !defender-exclusion',
    '',
    '==================== TIMELINE - last 30 days, oldest first =========================================',
    '(line: time [sources] file or event [status] => details <==== flags)',
    '',
    '2026-11-17 20:54:29 [USR] password of admin account Skodler set (or account created)',
    f'2026-11-17 23:18:32 [SVC] {SVC} [gone] => service smkWcFq (?) changed',
    f'2026-11-22 00:30:37 [AUT] TypeLib {TYPELIB} changed: {ADDIN}',
    '2026-12-04 03:20:00 [DEF] Defender detected: Trojan:Win64/SalatStealer.AT!MTB => process C:\\Windows\\System32\\svchost.exe',
    f'    file: {PAY}',
    f'    file: {ZEN}',
    f'2026-12-04 03:22:45 [DEF] Defender exclusion added or changed: {EXCLUSIONS}Paths\\{PAY} = 0x0 <==== !defender-tampered',
    '2026-12-04 03:23:00 [DEF] Defender detected: VirTool:Win32/DefenderTamperingRestore',
    '2026-12-04 12:30:48 [PSH] [anna] PowerShell history ConsoleHost_history.txt written (2 suspicious lines of 169)',
    f'2026-12-04 12:49:56 [RUN] [anna] Run dialog: {CACHE}',
    f'2026-12-04 12:50:10 [NEW] {CACHE}OneNoteRuntimeBroker.exe [unsigned] => zone 3',
    f'2026-12-04 13:00:00 [DEF] MPLog: DETECTIONEVENT MPSOURCE_USER Trojan:Win32/Ravartar!rfn file:{DLL};',
    '',
    '==================== PERSISTENCE - Run keys, services, scheduled tasks, Startup folders, WMI, with times ====',
    '--- WMI subscriptions ---',
    '',
    f'[wmi] Dock Filter => Dock Consumer, consumer action runs {DOCK} -trigger; filter query select * from'
    ' __instanceCreationEvent within 15',
    '',
    '--- TypeLib registrations ---',
    '',
    f'2026-11-22 00:30:37 [typelib] {TYPELIB}',
    f'    target: {ADDIN}',
    '',
    '==================== DEFENDER - detections, exclusions, settings ===================================',
    '',
    '2026-12-04 03:20:00 [1116] Defender detected: Trojan:Win64/SalatStealer.AT!MTB => process C:\\Windows\\System32\\svchost.exe',
    f'    file: {PAY}',
    f'2026-12-04 03:22:45 [5007] Defender exclusion added or changed: {EXCLUSIONS}Paths\\{PAY} = 0x0 <==== !defender-tampered',
    f'2026-12-04 03:22:47 [5007] Defender exclusion added or changed: {EXCLUSIONS}Processes\\host.exe = 0x0'
    ' <==== !defender-tampered',
    f'2026-12-04 03:22:50 [5007] Defender exclusion added or changed: {POLICY}Paths\\{EXCLUDED}\\ = 0x0 <==== !defender-tampered',
    f'2026-12-04 03:22:52 [5007] Defender exclusion added or changed: {EXCLUSIONS}TemporaryPaths\\\\\\?\\{DLL} = 0x380'
    ' <==== !defender-tampered',
    '2026-12-04 03:23:00 [1116] Defender detected: VirTool:Win32/DefenderTamperingRestore',
    f'2026-11-17 23:32:58 [1015] Defender detected: Behavior:Win32/DroppedKnownMalware => process {LOADER}',
    f'2026-12-04 13:00:00 DETECTIONEVENT MPSOURCE_USER Trojan:Win32/Ravartar!rfn file:{DLL};',
    f'2026-12-04 13:00:00 DETECTION_ADD#1 Trojan:Win32/Ravartar!rfn file:{DLL} PropBag [length: 0, data: (null)]',
    f'2026-12-04 13:05:00 DETECTION_ADD#2 Trojan:Win32/Pomal!rfn containerfile:{RAR} PropBag [length: 0, data: (null)]',
    f'2026-12-04 13:06:00 DETECTIONEVENT MPSOURCE_UNKNOWN Behavior:Win32/SuspEtherRpcConn.D behavior:process: {MSBUILD},'
    ' pid:14380:294340052557397;internalbehavior:D5714E7CBF8C',
    f'2026-12-04 13:07:00 DETECTION_ADD#1 Trojan:Win32/Pomal!rfn containerfile:{ZIP} <==== !known-malware',
    '',
    '--- Defender exclusions (current) ---',
    '',
    f'2026-12-01 15:50:09 [Paths] {GAME} <==== !defender-exclusion',
    '',
    '==================== DOWNLOADS AND OPENED FILES - browser downloads, opened files, extensions =======',
    '',
    f'2026-04-14 10:36:08 [anna] [Helium] {EXT} (Overboard) => loaded unpacked; id {EXT_ID} <==== !unpacked-extension',
    '',
    '==================== CLICKFIX - Run dialog, Explorer address bar, PowerShell history ===============',
    '--- Run dialog history (newest first) ---',
    '',
    f'2026-12-04 12:49:56 [anna] {CACHE} => order 1',
    '[anna] %temp% => order 2',
    '',
    '--- Explorer address bar: entries that are commands, not paths ---',
    '',
    '[anna] C:\\Games\\Robot Wars => entry url11 <==== !suspicious',
    '',
    '--- PowerShell console history: [anna] ConsoleHost_history.txt ---',
    '(C:\\Users\\anna\\AppData\\Roaming\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt: 169 lines,'
    ' 2 suspicious, last written 2026-12-04 12:30:48 UTC.)',
    '',
    '==================== REMOTE ACCESS - remote access tools, their logs ================================',
    '',
    f'2026-10-26 12:32:47 [TeamViewer] {TEAMVIEWER} => 16 connections',
    '',
    '==================== ACCOUNTS - local accounts, last sign-in, administrators, hidden accounts, account changes ====',
    '',
    'Skodler => password set 2026-11-17 20:54:29; enabled; admin; last sign-in 2026-12-03 16:24:55; sid S-1-5-21-1-2-3-1001',
    '',
    '--- Administrators ---',
    'DESKTOP-X\\Skodler',
    '',
    '==================== FILES - SHA256, signature and version of the files as they are on disk now ====',
    '',
    f'{PAY} => {"11" * 32}, signature unsigned',
    f'{ZEN} => {"22" * 32}, signature unsigned',
    f'{EXCLUDED}\\x.exe => {"33" * 32}, signature unsigned',
    f'{LOADER} => {"44" * 32}, signature unsigned',
    f'{EXT}\\content.js => {"55" * 32}',
    f'{CACHE}OneNoteRuntimeBroker.exe => {"66" * 32}, signature unsigned',
    f'{DLL} => {"77" * 32}, signature unsigned',
    f'{ADDIN} => {"88" * 32}, signature valid; signer Microsoft Corporation',
    f'{DOCK} => {"99" * 32}, signature valid; signer HP Inc.',
    f'{RAR} => {"aa" * 32}',
    f'{ZIP} => {"cc" * 32}',
    f'{MSBUILD} => {"bb" * 32}, signature valid; signer Microsoft Corporation',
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


class DefenderTests(SimpleTestCase):
    def setUp(self):
        self.links = self_links('spor', SPOR)

    def test_an_exclusion_links_the_excluded_file(self):
        for no in (no_of('2026-12-04 03:22:45 [5007]'), no_of('2026-12-04 03:22:45 [DEF]'),
                   no_of('2026-12-04 03:22:45 [Defender] Defender exclusions')):
            self.assertIn(files_line(PAY), linked(self.links, no), no)
        # The payload's detection colours its exclusion lines.
        self.assertEqual(self_status(self.links[str(no_of('2026-12-04 03:22:45 [5007]'))]), 'B')

    def test_a_folder_exclusion_speaks_for_the_files_inside(self):
        excluded = no_of('2026-12-04 03:22:50 [5007]')
        inside = files_line(EXCLUDED + '\\x.exe')
        self.assertIn(excluded, linked(self.links, inside))
        self.assertIn(inside, linked(self.links, excluded))

    def test_a_process_exclusion_by_name_and_a_temporary_path(self):
        facts = build('spor', LINES)
        self.assertIn('pfname:host.exe', facts.by_line[no_of('2026-12-04 03:22:47 [5007]')])
        self.assertIn(files_line(DLL), linked(self.links, no_of('2026-12-04 03:22:52 [5007]')))

    def test_mplog_records_link_their_file_and_rate_it(self):
        for no in (no_of('2026-12-04 13:00:00 DETECTIONEVENT'), no_of('2026-12-04 13:00:00 DETECTION_ADD'),
                   no_of('2026-12-04 13:00:00 [DEF] MPLog')):
            self.assertIn(files_line(DLL), linked(self.links, no), no)
        self.assertEqual(self_status(self.links[str(files_line(DLL))]), 'B')
        # An archive's "containerfile:", a behavior's "behavior:process: <path>, pid:...".
        self.assertIn(files_line(RAR), linked(self.links, no_of('2026-12-04 13:05:00 DETECTION_ADD#2')))
        self.assertIn(files_line(MSBUILD), linked(self.links, no_of('2026-12-04 13:06:00 DETECTIONEVENT')))

    def test_a_timeline_detection_links_each_file(self):
        found = linked(self.links, no_of('2026-12-04 03:20:00 [DEF]'))
        self.assertIn(files_line(PAY), found)
        self.assertIn(files_line(ZEN), found)
        self.assertIn(no_of('2026-12-04 03:20:00 [DEF]'), linked(self.links, files_line(ZEN)))

    def test_a_detection_summary_without_a_file_pairs_by_threat(self):
        summary = no_of('2026-12-04 03:23:00 [Defender]')
        self.assertEqual(linked(self.links, summary).get(no_of('2026-12-04 03:23:00 [1116]')), 'summary')

    def test_a_behavior_detection_links_its_process(self):
        behavior = no_of('2026-11-17 23:32:58 [1015]')
        self.assertIn(files_line(LOADER), linked(self.links, behavior))
        self.assertIn(behavior, linked(self.links, files_line(LOADER)))

    def test_a_list_of_paths_in_parentheses_is_no_path(self):
        # "(now 2: C:\a, C:\b)" names two paths, not "C:\a, C:\b"; the second still links.
        summary = no_of('2026-12-01 15:50:09 [Defender]')
        self.assertIn(no_of('2026-12-01 15:50:09 [Paths]'), linked(self.links, summary))
        self.assertNotIn('c:\\program files\\vortex, c:\\users\\username\\desktop\\beat.saber.v1.42.0',
                         build('spor', LINES).by_line.get(summary, []))

    def test_the_spor_note_is_no_part_of_the_process(self):
        m = _DEFENDER_PROCESS_RE.search('process D:\\Tools\\Spor.exe (Spor: Defender caught the file while Spor read it)')
        self.assertEqual(m.group(1), 'D:\\Tools\\Spor.exe')
        m = _DEFENDER_PROCESS_RE.search('action Quarantine; process C:\\x\\a b.exe; more')
        self.assertEqual(m.group(1), 'C:\\x\\a b.exe')


class EntryTests(SimpleTestCase):
    def setUp(self):
        self.links = self_links('spor', SPOR)

    def test_an_unpacked_extension_links_its_folder_and_id(self):
        summary = no_of('2026-04-14 10:36:08 [Downloads')
        listed = no_of('2026-04-14 10:36:08 [anna] [Helium]')
        self.assertIn(listed, linked(self.links, summary))
        self.assertIn(files_line(EXT + '\\content.js'), linked(self.links, summary))
        self.assertIn('ext:' + EXT_ID, build('spor', LINES).by_line[summary])

    def test_an_account_links_its_lines(self):
        lines = {no_of('2026-11-17 20:54:29 [Accounts]'), no_of('2026-11-17 20:54:29 [USR]'),
                 no_of('Skodler => password set'), no_of('DESKTOP-X\\Skodler')}
        for no in lines:
            found = linked(self.links, no)
            self.assertEqual({other for other in lines if other != no}, {other for other in found if other in lines}, no)
            self.assertEqual({found[other] for other in found if other in lines}, {'account'})

    def test_a_wmi_subscription_links_its_persistence_line_and_program(self):
        summary = no_of('[Persistence] WMI subscription')
        wmi = no_of('[wmi] Dock Filter')
        # The same program (no match, the stronger link) and the same subscription.
        self.assertIn(wmi, linked(self.links, summary))
        by_line = build('spor', LINES).by_line
        self.assertIn('wmi:dock filter', by_line[summary])
        self.assertIn('wmi:dock filter', by_line[wmi])
        self.assertIn(files_line(DOCK), linked(self.links, summary))
        self.assertIn(files_line(DOCK), linked(self.links, wmi))

    def test_a_service_of_unknown_start_type_links_its_event(self):
        summary = no_of('2026-11-17 23:18:32 [Persistence]')
        self.assertIn(no_of('2026-11-17 23:18:32 [SVC]'), linked(self.links, summary))

    def test_a_typelib_event_links_its_registration_and_file(self):
        event = no_of('2026-11-22 00:30:37 [AUT]')
        found = linked(self.links, event)
        self.assertEqual(found[no_of('2026-11-22 00:30:37 [typelib]')], 'registry')
        self.assertIn(files_line(ADDIN), found)

    def test_a_typed_folder_links_its_row_and_the_files_inside(self):
        typed = no_of('2026-12-04 12:49:56 [RUN]')
        found = linked(self.links, typed)
        self.assertIn(no_of('2026-12-04 12:49:56 [anna]'), found)
        self.assertIn(files_line(CACHE + 'OneNoteRuntimeBroker.exe'), found)

    def test_an_address_bar_finding_links_its_row(self):
        summary = no_of('[ClickFix] Explorer address bar')
        # A typed path links as the same path (no match), a typed command as the same text.
        self.assertIn(no_of('[anna] C:\\Games\\Robot Wars'), linked(self.links, summary))
        self.assertEqual(linked(self.links, no_of('[anna] %temp%')), {})   # typed once only
        self.assertIn('typed:%temp%', build('spor', LINES).by_line[no_of('[anna] %temp%')])

    def test_a_powershell_history_links_its_lines(self):
        lines = {no_of('2026-12-04 12:30:48 [ClickFix]'), no_of('2026-12-04 12:30:48 [PSH]'),
                 no_of('--- PowerShell console history')}
        for no in lines:
            self.assertEqual({other for other in linked(self.links, no) if other in lines}, lines - {no}, no)

    def test_a_path_in_parentheses_links_its_file(self):
        summary = no_of('2026-10-26 12:32:47 [Remote access]')
        self.assertIn(no_of('2026-10-26 12:32:47 [TeamViewer]'), linked(self.links, summary))


class ReviewFixTests(SimpleTestCase):
    """What the code review of these links found."""

    def test_an_old_exclusion_ends_before_its_details(self):
        # Spor 0.21.0: an Autodetect hit on an excluded folder names the exclusion, then the family.
        self.assertEqual(_exclusion_targets(f'Defender exclusion (Paths (policy)): {EXCLUDED} => NWHStealer: miner folder'),
                         [(EXCLUDED, 'folder')])
        self.assertEqual(_exclusion_targets(f'Defender exclusion (Paths): {EXCLUDED}'), [(EXCLUDED, 'folder')])
        self.assertEqual(_exclusion_targets(f'Defender exclusion (Processes (policy)): {PAY}'), [(PAY, 'file')])

    def test_an_mplog_records_flags_are_no_part_of_its_path(self):
        links = self_links('spor', SPOR)
        self.assertIn(files_line(ZIP), linked(links, no_of('2026-12-04 13:07:00 DETECTION_ADD#1')))

    def test_a_path_in_parentheses_ends_at_the_closing_one(self):
        self.assertEqual(_text_path(f'TeamViewer: 16 incoming connections ({TEAMVIEWER}) from 10.0.0.5'), TEAMVIEWER)
        self.assertEqual(_text_path(f'TeamViewer: 16 incoming connections ({TEAMVIEWER})'), TEAMVIEWER)

    def test_a_behaviors_process_is_linked_but_not_rated(self):
        links = self_links('spor', SPOR)
        self.assertIn(no_of('2026-12-04 13:06:00 DETECTIONEVENT'), linked(links, files_line(MSBUILD)))
        self.assertEqual(self_status(links[str(files_line(MSBUILD))]), '')

    def test_a_history_named_after_a_host_with_blanks(self):
        for text in ('[ClickFix] PowerShell history [anna] Visual Studio Code Host_history.txt => 2 suspicious lines',
                     '[PSH] PowerShell history Visual Studio Code Host_history.txt written (2 suspicious lines of 9)',
                     '--- PowerShell console history: [anna] Visual Studio Code Host_history.txt ---'):
            self.assertEqual(_HISTORY_RE.search(text).group(2), 'Visual Studio Code Host_history.txt', text)

    def test_an_account_name_with_blanks(self):
        for text in ('account John Doe created by DESKTOP-X$', 'password of admin account John Doe set (or account created)',
                     'password of John Doe reset by DESKTOP-X$', 'DESKTOP-X\\John Doe added to group Administrators by X'):
            names = [m.group(1) for m in (pattern.match(text) for pattern in _ACCOUNT_EVENT_RES) if m]
            self.assertEqual(names[:1], ['John Doe'], text)
        self.assertEqual(_ACCOUNT_MEMBER_RE.match('DESKTOP-X\\John Doe').group(1), 'John Doe')
        self.assertIsNone(_ACCOUNT_MEMBER_RE.match('NT AUTHORITY\\SYSTEM'))

    def test_an_mplog_threat_is_not_weakened_by_the_lines_own_entry(self):
        no = no_of('2026-12-04 13:00:00 DETECTIONEVENT')
        index = {'svc:x': [{'kind': 'mention', 'upload_id': 'spor', 'line_no': no, 'severity': 'i'}]}
        _text_entries('spor', LINES, spor_log.known_paths(LINES), index)
        self.assertEqual({entry['severity'] for entry in index[_path_key(DLL)] if entry['line_no'] == no}, {'b'})

    def test_an_exclusion_under_the_long_registry_root(self):
        line = no_of('2026-12-04 03:22:50 [5007]')
        long_root = list(LINES)
        long_root[line - 1] = long_root[line - 1].replace('HKLM\\', 'HKEY_LOCAL_MACHINE\\')
        links = self_links('spor', '\n'.join(long_root))
        self.assertIn(files_line(EXCLUDED + '\\x.exe'), linked(links, line))
