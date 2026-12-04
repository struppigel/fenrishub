"""Spor 0.16.0 log shapes: merged flags with a "why:" sub-line under the item
(!deceptive-name for a path made to look like log text, !defender-tampered for
hidden exclusions, !poses-as for a root certificate named like Windows' own),
"then:" files after a Run dialog command, REMOTE ACCESS "program:" and
"package:" lines."""

from django.test import SimpleTestCase

from .. import spor_extractors as se
from .. import spor_log
from ..correlations.spor_self import self_links
from ..correlations.spor_source import spor_log_entries
from ..file_hashes import extract_file_hashes
from ..log_highlighting import highlight_log, iter_lines
from . import test_spor_cert_links as certs
from . import test_spor_v015 as v015
from .spor_sample import EVIL_DLL, SPOR_V2, SYNTAX_PATH

SYNTAX_WHY = '    why: the path contains " => " or a status in brackets, made to look like log text'
# SPOR_V2 as Spor 0.16.0 writes it: !deceptive-name and the why: line under each item
V16 = (SPOR_V2.replace('Spor 0.1.0', 'Spor 0.16.0')
       .replace('    !log-syntax-in-name         the path', '    !deceptive-name             a name made to mislead, e.g. the path')
       .replace(f'[timeline NEW] {SYNTAX_PATH} <==== !log-syntax-in-name',
                f'[timeline NEW] {SYNTAX_PATH} <==== !deceptive-name\n{SYNTAX_WHY}')
       .replace(f'[NEW] {SYNTAX_PATH} [unsigned] => from https://example.com/ <==== !log-syntax-in-name',
                f'[NEW] {SYNTAX_PATH} [unsigned] => from https://example.com/ <==== !deceptive-name\n{SYNTAX_WHY}')
       .replace('[NEW] C:\\Users\\Bob\\Desktop\\b => fake.exe <==== !log-syntax-in-name',
                f'[NEW] C:\\Users\\Bob\\Desktop\\b => fake.exe <==== !deceptive-name\n{SYNTAX_WHY}'))
V16_LINES = V16.split('\n')
DOUBLE = 'C:\\Users\\Bob\\Downloads\\invoice.pdf.exe'


def no(needle, lines=V16_LINES):
    return next(index + 1 for index, line in enumerate(lines) if needle in line)


class DeceptiveNameTests(SimpleTestCase):
    def test_the_sample_has_no_old_flag(self):
        self.assertNotIn(spor_log.SYNTAX_FLAG, V16)
        self.assertEqual(V16.count(spor_log.DECEPTIVE_FLAG), 4)   # 3 lines and the legend

    def test_log_syntax_line_reads_the_why(self):
        self.assertTrue(spor_log.log_syntax_line(V16_LINES, no(f'[NEW] {SYNTAX_PATH}') - 1))
        other = [f'2026-11-18 08:00:00 [NEW] {DOUBLE} [unsigned] <==== !deceptive-name',
                 '    why: double extension (.pdf.exe)']
        self.assertFalse(spor_log.log_syntax_line(other, 0))
        self.assertTrue(spor_log.log_syntax_line([f'2026-11-18 08:00:00 [NEW] {SYNTAX_PATH} <==== !log-syntax-in-name'], 0))

    def test_the_path_resolves_against_files(self):
        known = spor_log.known_paths(V16_LINES)
        item = spor_log.split_item(V16_LINES[no(f'[NEW] {SYNTAX_PATH}') - 1], known)
        self.assertEqual((item.item, item.status, item.trusted), (SYNTAX_PATH, 'unsigned', True))

    def test_an_unresolved_deceptive_name_is_split_as_usual(self):
        # a double extension: not log syntax, so its line stays trusted without FILES
        item = spor_log.split_item(f'2026-11-18 08:00:00 [NEW] {DOUBLE} [unsigned] => from x <==== !deceptive-name', {})
        self.assertEqual((item.item, item.status, item.trusted), (DOUBLE, 'unsigned', True))

    def test_hash_rows_keep_the_syntax_path_whole(self):
        rows = {row.path for row in extract_file_hashes('Spor', V16) if row.source == 'spor'}
        self.assertIn(SYNTAX_PATH, rows)
        self.assertIn(EVIL_DLL, rows)
        # the unresolved "b => fake.exe" line names no file
        self.assertFalse([path for path in rows if path.endswith('\\b') or path.endswith('fake.exe')])

    def test_the_highlighter_shows_the_syntax_line_as_written(self):
        lines = {line.no: line for line in iter_lines(highlight_log('Spor', V16))}
        syntax = lines[no(f'[NEW] {SYNTAX_PATH}')]
        self.assertNotIn(('hl-dim', '[gone]'), syntax.tokens)
        self.assertIn(('hl-sev-w', '<==== !deceptive-name'), syntax.tokens)

    def test_a_why_line_is_plain_text(self):
        lines = {line.no: line for line in iter_lines(highlight_log('Spor', V16))}
        why = lines[no(f'[NEW] {SYNTAX_PATH}') + 1]
        self.assertIn(('hl-key', 'why:'), why.tokens)
        self.assertIn(('hl-dim', ' ' + SYNTAX_WHY.split('why: ', 1)[1]), why.tokens)


class MergedFlagLinkTests(SimpleTestCase):
    def test_hidden_exclusions_as_defender_tampered(self):
        spor = v015.SPOR.replace('Spor 0.15.0', 'Spor 0.16.0').replace('!hidden-exclusions', '!defender-tampered')
        index = {}
        spor_log_entries('u1', spor.split('\n'), index)
        entries = index['regval:windows defender|hideexclusionsfromlocaladmins']
        self.assertEqual(len(entries), 2)
        self.assertTrue(all(e['flags'] == ['!defender-tampered'] for e in entries))

    def test_a_root_certificate_posing_as_windows(self):
        links = self_links('spor-cert', certs.SPOR.replace('!custom-root', '!poses-as'))
        self.assertEqual(certs.linked(links, certs.MINER_NO),
                         {certs.SUMMARY_NO: certs.MATCH_CERTIFICATE, certs.ROOT_NO: certs.MATCH_CERTIFICATE})


RUN_SCRIPT = 'C:\\Users\\Ann\\AppData\\Local\\Temp\\Z594.ps1'
SVRHOST = 'C:\\Program Files\\Microsoft\\MSCVC\\DesktopClient\\svrhost.exe'
PACKAGE = 'C:\\Windows\\Action1\\package_downloads\\pkg1\\setup.exe'
CHAIN = '\n'.join([
    '==================== Spor 0.16.0 - forensic triage log =============================================',
    'Created:   2026-12-04 10:00:00 UTC (local time 11:00, UTC+01:00)',
    '',
    '==================== CLICKFIX - Run dialog, Explorer address bar, PowerShell history ==============',
    '--- Run dialog history (newest first) ---',
    '(line: time [user] command => order <==== flags)',
    '',
    '2026-12-03 00:52:54 [Ann] cmd => order 1 <==== !suspicious',
    f'    then: 2026-12-03 00:53:13 [NEW] {RUN_SCRIPT}',
    '    why: followed within 2 minutes by a new script',
    '',
    '==================== REMOTE ACCESS - webcam and microphone use, remote access tools ===============',
    '--- Remote access tools by signer, product and files ---',
    '(line: installed [tool] program [status] => kind; details <==== flags)',
    '',
    '2026-11-20 08:00:00 [ControlR] C:\\Program Files\\Microsoft\\MSCVC\\islass.exe => remote access <==== !remote-access !suspicious-rmm',
    f'    program: {SVRHOST} [unsigned]',
    '--- Remote access tools ---',
    '(line: time [tool] source => what)',
    '',
    '2026-11-21 08:00:00 [Action1] C:\\Windows\\Action1\\ => agent folder',
    f'    package: 2026-11-21 08:05:00 {PACKAGE}',
    '',
    '==================== End of log. Scan took 9.9 s ====',
])
CHAIN_LINES = CHAIN.split('\n')


class NewSubLineTests(SimpleTestCase):
    def test_then_program_and_package_lines_are_files(self):
        mentions = {(m.path, m.role) for m in spor_log.iter_mentions(CHAIN_LINES)}
        self.assertIn((RUN_SCRIPT, 'then'), mentions)
        self.assertIn((SVRHOST, 'program'), mentions)
        self.assertIn((PACKAGE, 'package'), mentions)

    def test_they_are_items_of_their_own_in_a_block(self):
        for key, path in (('then', RUN_SCRIPT), ('package', PACKAGE)):
            text = next(line.strip() for line in CHAIN_LINES if line.strip().startswith(key + ':'))
            self.assertEqual(se.line_path(text, sub_line=True).lower(), path.lower())
            self.assertFalse(se.is_entry_line(text, sub_line=True))

    def test_a_why_line_is_part_of_its_entry(self):
        self.assertTrue(se.is_entry_line('why: followed within 2 minutes by a new script', sub_line=True))
