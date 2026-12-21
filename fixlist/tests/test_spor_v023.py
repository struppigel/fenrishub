"""Spor 0.23.0 lists new files of every type and new random-named folders
right in AppData and ProgramData: file path rules match these lines, they are
coloured and linked (also from FRST lines, and a folder to the files inside),
and Spor's copy of the random-name model has the same tables."""

import unittest
from pathlib import Path

from django.conf import settings
from django.test import SimpleTestCase, TestCase

from .. import frst_extractors as ex
from .. import random_name_model as model
from ..analyzer import analyze_log_text, parse_rule_for_line
from ..case_correlations import correlations_for_upload
from ..correlations.spor_self import self_links
from ..log_highlighting import highlight_log, iter_lines
from ..models import ClassificationRule, InfectionCase, InfectionCaseLog, UploadedLogFileHash
from .factories import make_uploaded_log, make_user
from .log_analyzer_api_shared import LogAnalyzerApiBaseTestCase
from .test_more_correlations import cache_parsed

B = ClassificationRule.STATUS_MALWARE
LOCAL = 'C:\\Users\\Bob\\AppData\\Local'
DATA = f'2026-12-03 00:53:29 [NEW] {LOCAL}\\ifwf.e4 => 1564221 bytes'
IMAGE = (f'2026-12-03 00:53:29 [NEW] {LOCAL}\\4f7P3U.png => 64 bytes; named like an image, but its content is none'
         ' <==== !fake-image')
FOLDER = f'2026-12-03 00:53:29 [NEW] {LOCAL}\\7WP65k78z4PQxKD\\ => new folder with a random-looking name, empty'
SPOR = '\n'.join([
    '==================== Spor 0.23.0 - forensic triage log ====================',
    '==================== TIMELINE - last 30 days, oldest first ====================',
    DATA, IMAGE, FOLDER,
])
SPOR_TABLES = Path(settings.BASE_DIR) / 'tools' / 'Spor' / 'resources' / 'randomname.txt'


class SporTopFilesTests(LogAnalyzerApiBaseTestCase):
    def _statuses(self, name):
        path = f'C:\\Users\\anna\\AppData\\Local\\{name}'   # another user's folder
        ClassificationRule.objects.create(
            owner=self.user, status=B, match_type=ClassificationRule.MATCH_FILEPATH, source_text=path,
            filepath=path, normalized_filepath=ex.path_key(path), all_log_types=True,
        )
        return [line['dominant_status'] for line in analyze_log_text(SPOR, log_type='Spor')['lines']][2:]

    def test_a_data_file(self):
        self.assertEqual(self._statuses('ifwf.e4'), [B, '?', '?'])

    def test_a_flagged_image(self):
        self.assertEqual(self._statuses('4f7P3U.png'), ['?', B, '?'])

    def test_a_folder(self):
        # without the trailing backslash, as FRST lists folders
        self.assertEqual(self._statuses('7WP65k78z4PQxKD'), ['?', '?', B])

    def test_a_rule_from_a_line_takes_the_path(self):
        rule = parse_rule_for_line(DATA, B, log_type='Spor')
        self.assertEqual(rule['match_type'], ClassificationRule.MATCH_FILEPATH)
        self.assertEqual(rule['filepath'], f'{LOCAL}\\ifwf.e4')


KNOWN_FOLDER = ('2026-12-03 00:53:30 [{}] C:\\ProgramData\\46b035aabd1\\ => known malware Vidar: folder with an 11-12 hex name'
                ' in ProgramData; new folder with a random-looking name, empty <==== !known-malware')
FULL = '\n'.join([
    '==================== Spor 0.23.0 - forensic triage log ====================',
    'Created:   2026-12-04 03:46:19 UTC (local time 11:46, UTC+08:00)',
    '==================== SUMMARY - flagged items; details in the sections below ====================',
    IMAGE.replace('[NEW]', '[timeline NEW]'),
    KNOWN_FOLDER.format('timeline NEW'),
    '==================== TIMELINE - last 30 days, oldest first ====================',
    DATA, IMAGE, FOLDER, KNOWN_FOLDER.format('NEW'),
    '==================== PREFETCH - programs run and the files they loaded ====================',
    '2026-12-03 00:53:32 C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe <==== !lolbin',
    f'    loaded: {LOCAL}\\7WP65k78z4PQxKD\\8HSJMTQZADE.EXE [gone]',
    '==================== FILES - SHA256, signature and version of the files as they are on disk now ====================',
    f'{LOCAL}\\4f7P3U.png => {"ed" * 32}',
])
FULL_LINES = FULL.split('\n')


def number(line):
    return FULL_LINES.index(line) + 1


class SporTopFilesLinkTests(SimpleTestCase):
    def setUp(self):
        self.links = self_links('spor-v023', FULL)

    def linked(self, no):
        return {entry['line_no'] for entry in self.links.get(str(no), ())}

    def test_the_image_links_to_summary_and_files(self):
        self.assertEqual(self.linked(number(IMAGE)), {4, len(FULL_LINES)})

    def test_the_folder_and_the_file_loaded_from_it(self):
        folder, loaded = number(FOLDER), len(FULL_LINES) - 2
        self.assertIn(loaded, self.linked(folder))
        self.assertIn(folder, self.linked(loaded))
        # not to the other files next to it
        self.assertNotIn(number(DATA), self.linked(folder))

    def test_a_known_folder_links_to_its_summary_line(self):
        timeline = number(KNOWN_FOLDER.format('NEW'))
        self.assertIn(5, self.linked(timeline))
        self.assertIn(timeline, self.linked(5))

    def test_colours(self):
        tokens = {line.no: line.tokens for line in iter_lines(highlight_log('Spor', FULL))}
        self.assertIn(('hl-sev-w', '<==== !fake-image'), tokens[number(IMAGE)])
        self.assertIn(('hl-sev-b', '<==== !known-malware'), tokens[number(KNOWN_FOLDER.format('NEW'))])
        self.assertIn(('hl-path', f'{LOCAL}\\7WP65k78z4PQxKD\\'), tokens[number(FOLDER)])
        self.assertIn(('hl-path', f'{LOCAL}\\ifwf.e4'), tokens[number(DATA)])


ROAMING = 'C:\\Users\\Bob\\AppData\\Roaming\\Gelhn83V.exe'
SETUP = 'C:\\Users\\Bob\\Downloads\\ScreenConnect.ClientSetup.exe'
APP = f'{LOCAL}\\Temp\\app\\'
DELETED = f'2026-12-03 00:50:00 [USN] {ROAMING} [gone] => deleted 2026-12-03 00:52:00 (change journal)'
DELETED_ROW = f'2026-12-03 00:50:00 {ROAMING} [gone] => deleted 2026-12-03 00:52:00'
FOLDED = (f'2026-12-03 00:51:00 [USN] {APP} => 6 programs, scripts and DLLs created and deleted again, '
          'last deleted 2026-12-03 00:53:00')
FILES = '    files: run.exe, sub\\f0.dll, f1.dll, f2.dll, f3.dll, f4.dll'
SCAN = '2026-12-03 01:06:01 [{}] Defender full scan aborted: reason 0 (Unbekannt); started by PC\\Bob'
NEW_SETUP = f'2026-12-03 00:40:00 [NEW] {SETUP} => downloaded from the internet (no URL saved)'
ON_DISK = (f'2026-12-03 00:40:00 [ScreenConnect] {SETUP} => remote access; on disk, no service, task or process found; '
           'no run trace in the time window <==== !remote-access')
ON_DISK_SUMMARY = (f'2026-12-03 00:40:00 [Remote access] remote access tool ScreenConnect: {SETUP} => on disk, no service, '
                   'task or process found; no run trace in the time window <==== !remote-access')
LOADED = [f'    loaded: {APP}sub\\f0.dll [gone]', f'    loaded: {APP}run.exe [gone]']
OTHER_LOADED = f'    loaded: {APP}other.dll [gone]'
REVIEW_LINES = [
    '==================== Spor 0.23.0 - forensic triage log ====================',
    '==================== SUMMARY - flagged items; details in the sections below ====================',
    ON_DISK_SUMMARY,
    '==================== TIMELINE - last 30 days, oldest first ====================',
    NEW_SETUP, DELETED, FOLDED, FILES, SCAN.format('DEF'),
    '==================== PREFETCH - programs run and the files they loaded ====================',
    '2026-12-03 00:51:30 C:\\Windows\\System32\\cmd.exe', *LOADED, OTHER_LOADED,
    '==================== TIMESTOMPING - files with faked timestamps (NTFS change journal) ====================',
    '--- Programs and scripts created and deleted again ---',
    DELETED_ROW, FOLDED.replace('[USN] ', ''), FILES,
    '==================== DEFENDER - detections, setting changes ====================',
    '--- Defender scans ---',
    SCAN.format('1002'),
    '==================== REMOTE ACCESS - remote access tools ====================',
    '--- Remote access tools by signer, product and files ---',
    ON_DISK,
]


class SporDeletedFilesScansAndToolsTests(LogAnalyzerApiBaseTestCase):
    """The other new lines of 0.23.0: folded deleted files, Defender scans, remote access tools on disk."""

    def matched(self, path):
        ClassificationRule.objects.create(
            owner=self.user, status=B, match_type=ClassificationRule.MATCH_FILEPATH, source_text=path,
            filepath=path, normalized_filepath=ex.path_key(path), all_log_types=True,
        )
        lines = analyze_log_text('\n'.join(REVIEW_LINES), log_type='Spor')['lines']
        return {line['line'] for line in lines if line['dominant_status'] == B}

    def linked(self, line):
        links = self_links('spor-review', '\n'.join(REVIEW_LINES))
        return {REVIEW_LINES[entry['line_no'] - 1] for entry in links.get(str(REVIEW_LINES.index(line) + 1), ())}

    def test_rules_match_a_deleted_file(self):
        self.assertEqual(self.matched(ROAMING), {DELETED, DELETED_ROW})

    def test_rules_match_a_tool_on_disk(self):
        # the SUMMARY line names a tool, not a file: exact rules, as for the tools that run
        self.assertEqual(self.matched(SETUP), {NEW_SETUP, ON_DISK})

    def test_links(self):
        self.assertIn(DELETED_ROW, self.linked(DELETED))
        self.assertNotIn(DELETED, self.linked(FOLDED))   # a folder's line stands for its own files only

    def test_a_folded_file_links_to_its_folders_lines(self):
        section = FOLDED.replace('[USN] ', '')
        for loaded in LOADED:
            with self.subTest(loaded):
                self.assertLessEqual({FOLDED, section}, self.linked(loaded))
        self.assertLessEqual({section, *LOADED}, self.linked(FOLDED))
        self.assertNotIn(OTHER_LOADED, self.linked(FOLDED))   # in the folder, but not one of the names
        self.assertLessEqual({ON_DISK, ON_DISK_SUMMARY}, self.linked(NEW_SETUP))

    def test_details_of_a_deleted_file(self):
        path = f'{LOCAL}\\Temp\\x\\version.dll'
        row = (f'2026-12-03 00:50:00 {path} [gone] => deleted 2026-12-03 00:52:00; named like a Windows DLL; '
               '+2 more times since 2026-12-03 00:41:00')
        rule = parse_rule_for_line(row, B, log_type='Spor')
        self.assertEqual((rule['match_type'], rule['filepath']), (ClassificationRule.MATCH_FILEPATH, path))
        event = row.replace(f' {path}', f' [USN] {path}').replace('00:52:00;', '00:52:00 (change journal);')
        log = [*REVIEW_LINES, '==================== TIMESTOMPING - again ====================', row]
        log.insert(log.index(DELETED), event)
        links = self_links('spor-review', '\n'.join(log))
        self.assertIn(len(log), {entry['line_no'] for entry in links[str(log.index(event) + 1)]})

    def test_a_scan_is_no_file(self):
        self.assertEqual(self.linked(SCAN.format('DEF')), {SCAN.format('1002')})
        self.assertEqual(self.linked(SCAN.format('1002')), {SCAN.format('DEF')})

    def test_colours(self):
        tokens = {line.no: line.tokens for line in iter_lines(highlight_log('Spor', '\n'.join(REVIEW_LINES)))}
        self.assertIn(('hl-path', APP), tokens[REVIEW_LINES.index(FOLDED) + 1])
        self.assertIn(('hl-path', SETUP), tokens[REVIEW_LINES.index(ON_DISK) + 1])


class FrstToSporTopFilesTests(TestCase):
    """The FRST lines of the same items show what Spor says about them."""

    DATA = f'2026-12-03 08:53 - 2026-12-03 08:53 - 001564221 _____ () {LOCAL}\\ifwf.e4'
    IMAGE = f'2026-12-03 08:53 - 2026-12-03 08:53 - 000000064 _____ () {LOCAL}\\4f7P3U.png'
    FOLDER = f'2026-12-03 08:53 - 2026-12-03 08:53 - 000000000 ____D {LOCAL}\\7WP65k78z4PQxKD'

    def test_each_line_gets_the_spor_line(self):
        user = make_user()
        case = InfectionCase.objects.create(owner=user, username='bob')
        statuses = {self.DATA: '?', self.IMAGE: '?', self.FOLDER: '?'}
        frst = make_uploaded_log('frst-v023', log_type='FRST', forum_username='nobody',
                                 content='\n'.join(['Scan result of Farbar Recovery Scan Tool (FRST)', *statuses]))
        cache_parsed(frst, statuses)
        spor = make_uploaded_log('spor-v023', log_type='Spor', content=FULL, forum_username='nobody')
        UploadedLogFileHash.rebuild_for(spor)
        for log in (frst, spor):
            InfectionCaseLog.objects.create(case=case, uploaded_log=log, added_by=user)
        lines = correlations_for_upload(frst, user)['lines']
        for frst_line, spor_line in ((self.DATA, DATA), (self.IMAGE, IMAGE), (self.FOLDER, FOLDER)):
            with self.subTest(frst_line):
                self.assertIn(number(spor_line), {entry.get('line_no') for entry in lines.get(frst_line, ())
                                                  if entry['upload_id'] == 'spor-v023'})


NEST = 'E:\\' + '_\\' * 15
ATTR = 'attributes archive; created 2020-01-01 00:00:00; modified 2026-12-09 18:54:05; size 5 bytes'
WORM_SUMMARY = ('2020-01-01 00:00:00 [USB drives] DLL side-loading: E:\\UsbConfig.exe (signed by Element 5 Limited Liability '
                'Company) => side-loads u2ec.dll <==== !sideload')
WORM_COPY = (f'2020-01-01 00:00:00 [Autodetect] {NEST}u2ec.dll [unsigned] => HIUPAN: nested "_" folders on a USB drive with '
             "the worm's copy <==== !known-malware")
WORM_FOLDER = '2026-12-21 10:26:03 [USB drives] E:\\_\\ => attributes hidden, folder <==== !usb-worm'
ROOT_HOST = f'E:\\UsbConfig.exe => {ATTR}; side-loads u2ec.dll <==== !root-program'
ROOT_DLL = f'E:\\u2ec.dll [unsigned] => {ATTR}; loaded by UsbConfig.exe (signed by Element 5) <==== !root-program !sideload'
FOLDER_ROW = 'E:\\_\\ => attributes hidden, folder; created 2026-12-21 10:26:03; modified 2026-12-21 10:26:03 <==== !usb-worm'
COPY_HOST = f'{NEST}UsbConfig.exe => {ATTR}; side-loads u2ec.dll'
COPY_DLL = f'{NEST}u2ec.dll [unsigned] => {ATTR}; loaded by UsbConfig.exe (signed by Element 5) <==== !sideload'
WORM_LINES = [
    '==================== Spor 0.23.0 - forensic triage log ====================',
    '==================== SUMMARY - flagged items; details in the sections below ====================',
    WORM_SUMMARY, '    dll: E:\\u2ec.dll [unsigned]', WORM_COPY, WORM_FOLDER,
    '==================== USB DRIVES - removable drives, worm signs ====================',
    '--- Contents of E:\\ (STICK) ---',
    ROOT_HOST, ROOT_DLL, FOLDER_ROW,
    "    why: hidden folder without a letter or digit in its name in the root of a removable drive (a USB worm's folder)",
    COPY_HOST, COPY_DLL,
]


class SporUsbSideloadTests(SimpleTestCase):
    """A USB worm that side-loads its DLL (HIUPAN) in USB DRIVES."""

    def setUp(self):
        self.links = self_links('spor-usb', '\n'.join(WORM_LINES))

    def linked(self, line):
        entries = self.links.get(str(WORM_LINES.index(line) + 1), ())
        return {WORM_LINES[entry['line_no'] - 1] for entry in entries}

    def test_the_host_and_its_dll_link(self):
        self.assertIn(ROOT_DLL, self.linked(ROOT_HOST))
        self.assertIn(ROOT_HOST, self.linked(ROOT_DLL))
        self.assertIn(COPY_DLL, self.linked(COPY_HOST))

    def test_the_summary_links_to_the_listing(self):
        self.assertIn(ROOT_HOST, self.linked(WORM_SUMMARY))
        self.assertIn(COPY_DLL, self.linked(WORM_COPY))
        self.assertIn(FOLDER_ROW, self.linked(WORM_FOLDER))

    def test_colours(self):
        tokens = {line.no: line.tokens for line in iter_lines(highlight_log('Spor', '\n'.join(WORM_LINES)))}

        def of(line):
            return tokens[WORM_LINES.index(line) + 1]
        self.assertIn(('hl-sev-w', '<==== !usb-worm'), of(FOLDER_ROW))
        self.assertIn(('hl-path', f'{NEST}UsbConfig.exe'), of(COPY_HOST))
        self.assertIn(('hl-sev-w', '<==== !sideload'), of(COPY_DLL))
        self.assertIn(('hl-sev-b', '<==== !known-malware'), of(WORM_COPY))


RUN_OLD, RUN_NEW = (f'{LOCAL}\\Temp\\run_{name}\\' for name in ('0839010c', '36ed1bcf'))
RUNS = (f'2026-12-03 00:51:00 {RUN_NEW} => 6 DLLs created and deleted again, last deleted 2026-12-03 00:53:00; '
        'also in 1 similar folder since 2026-12-03 00:41:00')
ONE_FILE = f'2026-12-03 00:51:00 {RUN_NEW}setup.exe [gone] => deleted 2026-12-03 00:52:00; also in 1 similar folder since 2026-12-03 00:41:00'
ONE_FILE_OLD = f'    path: {RUN_OLD}setup.exe [gone] => 2026-12-03 00:41:00; deleted 2026-12-03 00:42:00'
RESET = 'C:\\Recovery\\OEM\\C\\Data\\LazyDeploy.sch'
RESET_SUMMARY = (f'2026-12-02 22:29:47 [Persistence] task copy: {RESET} => created in the time window '
                 '(file last changed 2026-10-20 19:44:22) <==== !reset-config')
RESET_ROW = f'2026-10-20 19:44:22 [task copy] {RESET} <==== !reset-config'
SIMILAR_LINES = [
    '==================== Spor 0.23.0 - forensic triage log ====================',
    '==================== SUMMARY - flagged items; details in the sections below ====================',
    RESET_SUMMARY,
    '==================== PREFETCH - programs run and the files they loaded ====================',
    '2026-12-03 00:41:30 C:\\Windows\\System32\\cmd.exe',
    f'    loaded: {RUN_OLD}f1.dll [gone]', f'    loaded: {RUN_OLD}setup.exe [gone]', f'    loaded: {RUN_OLD}other.dll [gone]',
    '==================== TIMESTOMPING - files with faked timestamps (NTFS change journal) ====================',
    '--- Programs and scripts created and deleted again ---',
    RUNS, '    files: f0.dll, f1.dll, f2.dll, f3.dll, f4.dll, f5.dll',
    f'    path: {RUN_OLD} => 2026-12-03 00:41:00; deleted 2026-12-03 00:43:00',
    ONE_FILE, ONE_FILE_OLD,
    '==================== PERSISTENCE - Run keys, services, scheduled tasks ====================',
    '--- Reset and setup hooks ---',
    RESET_ROW,
]


class SporSimilarFoldersTests(SimpleTestCase):
    """The same deleted files in similar folders are one line, the older folders on its path: lines."""

    def setUp(self):
        self.links = self_links('spor-similar', '\n'.join(SIMILAR_LINES))

    def linked(self, line):
        entries = self.links.get(str(SIMILAR_LINES.index(line) + 1), ())
        return {SIMILAR_LINES[entry['line_no'] - 1] for entry in entries}

    def test_a_file_of_an_older_folder_links_to_the_folders_line(self):
        self.assertIn(RUNS, self.linked(f'    loaded: {RUN_OLD}f1.dll [gone]'))
        self.assertNotIn(RUNS, self.linked(f'    loaded: {RUN_OLD}other.dll [gone]'))

    def test_an_older_file_links_to_its_path_line(self):
        self.assertTrue({ONE_FILE, ONE_FILE_OLD} & self.linked(f'    loaded: {RUN_OLD}setup.exe [gone]'))

    def test_a_reset_file_links_although_the_times_differ(self):
        self.assertIn(RESET_ROW, self.linked(RESET_SUMMARY))


class SporRandomNameTablesTests(SimpleTestCase):
    @unittest.skipUnless(SPOR_TABLES.exists(), 'Spor is a repository of its own, not checked out here')
    def test_the_same_tables(self):
        rows = [line.split('\t', 1) for line in SPOR_TABLES.read_text(encoding='utf-8').splitlines()
                if line and not line.startswith('#')]
        tables = dict(row for row in rows if row[0] != 'clean')
        self.assertEqual(tables, {'letters-from': model.LATSRC, 'letters-to': model.LATDST, 'symbols': model.CH,
                                  'letter-costs': model.T3, 'case-costs': model.K4})
        self.assertEqual({row[1] for row in rows if row[0] == 'clean'}, model.CLEAN_NAMES)
