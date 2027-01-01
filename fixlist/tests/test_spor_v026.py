"""Spor 0.26.0 lists the files next to the program of a suspicious Run entry
as "folder file:" sub-lines (PlugX's side-loaded DLL): each is an item of its
own, while the notes under the same key are details of the entry."""

from django.test import SimpleTestCase

from .. import spor_extractors as se
from .. import spor_log
from ..analyzer import analyze_log_text
from ..correlations import spor_self
from ..correlations.related import _inside_what
from ..log_highlighting import highlight_log
from ..models import ClassificationRule
from .log_analyzer_api_shared import LogAnalyzerApiBaseTestCase

FOLDER = 'C:\\ProgramData\\AdobeManagerENz'
DLL = f'{FOLDER}\\hpcustpartui.dll'
DATA = f'{FOLDER}\\data.dat'
RUN = 'HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run\\AdobeManagerENz'
LINES = [
    '==================== Spor 0.26.0 - forensic triage log ====================',
    '==================== PERSISTENCE - Run keys, services ====================',
    '--- Run keys (all entries) ---',
    '',
    f'2026-12-30 23:49:13 [run] {RUN}',
    f'    program: {FOLDER}\\HPCustParticUI.exe',
    '    arguments: 344',
    f'    folder file: {DLL} [unsigned] => 81920 bytes; hidden',
    f'    folder file: {DATA} => 612352 bytes',
    '    folder file: +3 more',
]
FILES = [
    '==================== FILES - signature and hashes ====================',
    f'{DLL} [unsigned] => signature unsigned; sha256 ' + 'a' * 64,
]


class SporFolderFileTests(SimpleTestCase):
    def test_files_are_mentions_of_the_run_entry(self):
        mentions = [m for m in spor_log.iter_mentions(LINES) if m.role == 'folder file']
        self.assertEqual([(m.path, m.status) for m in mentions], [(DLL, 'unsigned'), (DATA, '')])
        self.assertEqual({m.parent for m in mentions}, {RUN})

    def test_a_file_is_no_part_of_the_entry_but_a_note_is(self):
        self.assertFalse(se.is_entry_line(LINES[7].strip(), sub_line=True))
        self.assertEqual(se.line_path(LINES[7].strip(), sub_line=True), DLL)
        for note in ('no DLL in the folder', 'folder gone', 'no access', '+3 more'):
            self.assertTrue(se.is_entry_line(f'folder file: {note}', sub_line=True), note)

    def test_highlighting(self):
        lines = {line.no: line.tokens for section in highlight_log('Spor', '\n'.join(LINES)).sections
                 for line in section.lines}
        self.assertIn(('hl-key', 'folder file:'), lines[8])
        self.assertIn(('hl-path', DLL), lines[8])
        self.assertIn(('hl-sev-w', '[unsigned]'), lines[8])

    def test_the_dll_line_and_its_files_line_link_to_each_other(self):
        links = spor_self.compute('some-log', '\n'.join(LINES + FILES))
        dll_no, files_no = 8, len(LINES) + 2
        self.assertIn(files_no, [entry['line_no'] for entry in links.entries(dll_no)])
        [back] = [entry for entry in links.entries(files_no) if entry['line_no'] == dll_no]
        self.assertEqual((back['role'], back['parent']), ('folder file', RUN))

    def test_a_folder_summary_reads_as_a_plural(self):
        self.assertEqual(_inside_what({'kind': 'mention', 'role': 'folder file'}), 'folder files')
        self.assertEqual(_inside_what({'kind': 'mention', 'role': 'deleted by MAU'}), 'deleted by MAU')


class SporFolderFileRuleTests(LogAnalyzerApiBaseTestCase):
    def test_a_filepath_rule_matches_the_dll_line_only(self):
        ClassificationRule.objects.create(
            owner=self.user, status='B', match_type=ClassificationRule.MATCH_FILEPATH, source_text=DLL,
            filepath=DLL, normalized_filepath=DLL.lower(), all_log_types=True,
        )
        lines = analyze_log_text('\n'.join(LINES), log_type='Spor')['lines']
        self.assertEqual([line['line'].strip() for line in lines if line['dominant_status'] == 'B'], [LINES[7].strip()])
