"""Spor 0.24.1: SUMMARY's service, Run entry and Startup lines have the
arguments of their program ("=> arguments ..."), like a task's: file path
rules, highlighting and the links within the log read them."""

from django.test import SimpleTestCase

from .. import spor_extractors as se
from ..correlations.spor_self import self_links
from ..log_highlighting import highlight_log, iter_lines

NODE = 'C:\\Program Files\\nodejs\\node.exe'
SCRIPT = 'C:\\ProgramData\\evil\\z.js'
AUDIO = 'C:\\ProgramData\\ReaItekHD\\taskhostw.exe'
LNK = 'C:\\Users\\Bob\\Start\\a.lnk'
LOG = '\n'.join([
    '==================== Spor 0.24.1 - forensic triage log ====================',
    '==================== SUMMARY - what to look at first ====================',
    f'2026-10-11 12:00:01 [Persistence] service EvilSvc (auto): {NODE} [unsigned] => arguments {SCRIPT} --x <==== !unsigned',
    f'2026-10-11 12:00:02 [Persistence] service installed: OtherSvc: {NODE} => arguments "{SCRIPT}";'
    ' +2 more times since 2026-10-30 02:11 <==== !new-service',
    f'2026-10-11 12:00:03 [Persistence] Run entry Realtek HD Audio = {AUDIO} [unsigned] => arguments -s {SCRIPT},Start'
    ' <==== !poses-as',
    f'2026-10-11 12:00:04 [Persistence] Startup item {LNK} -> {NODE} => arguments {SCRIPT} <==== !startup-item',
    '==================== PERSISTENCE - Run keys ====================',
    '--- Run keys (all entries) ---',
    '2026-10-11 12:00:03 [run] HKU\\Bob\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Realtek HD Audio <==== !poses-as',
    f'    program: {AUDIO} [unsigned]',
    f'    arguments: -s {SCRIPT},Start',
    '--- Services and drivers ---',
    f'2026-10-11 12:00:01 [service] EvilSvc => {NODE} [unsigned], start auto <==== !unsigned',
    f'    arguments: {SCRIPT} --x',
    '--- Services installed in the last 30 days (System event 7045) ---',
    f'2026-10-11 12:00:02 [service] LocalSystem OtherSvc => {NODE} <==== !new-service',
    f'    arguments: "{SCRIPT}"',
    '--- Startup folders ---',
    f'2026-10-11 12:00:04 [startup] {LNK}',
    f'    target: {NODE} => arguments {SCRIPT}',
    '==================== TIMELINE - everything by time ====================',
    f'2026-10-11 11:59:00 [NEW] {SCRIPT}',
    f'2026-10-11 11:59:00 [NEW] {AUDIO}',
    '==================== End of log. Scan took 9.9 s ====================',
])
LINES = LOG.split('\n')


def no_of(needle):
    return next(index + 1 for index, line in enumerate(LINES) if needle in line)


SUMMARIES = {
    'service': no_of('] service EvilSvc'), 'installed': no_of('service installed:'),
    'run': no_of('Run entry'), 'startup': no_of('Startup item'),
}


class ArgumentLineTests(SimpleTestCase):
    def test_the_path_is_the_program_not_the_argument(self):
        paths = {kind: se.line_path(LINES[no - 1]) for kind, no in SUMMARIES.items()}
        self.assertEqual(paths, {'service': NODE, 'installed': NODE, 'run': AUDIO, 'startup': NODE})

    def test_program_and_script_are_paths_of_their_own(self):
        lines = {line.no: line for line in iter_lines(highlight_log('Spor', LOG))}
        for no, line in enumerate(LINES, 1):
            if SCRIPT not in line:
                continue
            with self.subTest(line=line):
                self.assertEqual(''.join(value for _cls, value in lines[no].tokens), line)
                paths = [value for cls, value in lines[no].tokens if cls == 'hl-path']
                self.assertEqual(paths, [path for path in (LNK, AUDIO, NODE, SCRIPT) if path in line])

    def test_a_folder_with_blanks_stays_whole(self):
        text = '    arguments: C:\\Tool 1.2 beta\\a b.exe -x "C:\\My.app data\\c.txt" /y'
        lines = {line.no: line for line in iter_lines(highlight_log('Spor', '\n'.join([*LINES[:2], text])))}
        self.assertEqual([value for cls, value in lines[3].tokens if cls == 'hl-path'],
                         ['C:\\Tool 1.2 beta\\a b.exe', 'C:\\My.app data\\c.txt'])

    def test_links_within_the_log(self):
        links = self_links('spor-v0241', LOG)

        def linked(no):
            return {entry['line_no'] for entry in links.get(str(no), ())}
        script = no_of(f'[NEW] {SCRIPT}')
        for kind, no in SUMMARIES.items():
            with self.subTest(kind=kind):
                self.assertIn(script, linked(no))       # the script it runs
                self.assertIn(no, linked(script))
        self.assertIn(no_of('[service] EvilSvc'), linked(SUMMARIES['service']))
        self.assertIn(no_of('LocalSystem OtherSvc'), linked(SUMMARIES['installed']))
        self.assertIn(no_of('[startup]'), linked(SUMMARIES['startup']))
        self.assertIn(no_of('[run]'), linked(SUMMARIES['run']))
        self.assertIn(no_of(f'[NEW] {AUDIO}'), linked(SUMMARIES['run']))
