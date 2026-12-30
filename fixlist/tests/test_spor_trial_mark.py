"""Spor 0.25.0: flagged lines a new whitelist rule on trial would hide end
with " ~" after their flags ("<==== !upload ~"). The mark is no flag: colours,
the summary box, links, looked-up files and rules are those of the line
without it. Root certificate tags add up (!custom-root, !new-root, !poses-as)."""

from django.test import SimpleTestCase

from .. import spor_log as sl
from ..analyzer import parse_rule_for_line
from ..correlations.entries import MATCH_CERTIFICATE
from ..correlations.spor_self import compute, self_links
from ..correlations.spor_source import PSCOMMAND_PREFIX, build
from ..file_hashes import extract_file_hashes
from ..log_highlighting import highlight_log
from ..models import ClassificationRule
from .test_spor_cert_links import MINER_NO, ROOT_NO, SPOR as CERT_LOG, SUMMARY_NO, linked

MARK = sl.AGGR_MARK
PLAYER = 'C:\\Program Files (x86)\\Roblox\\Versions\\version-0123456789abcdef\\RobloxPlayerBeta.exe'
TOOL = 'C:\\Tools\\tool.exe'
UPLOAD = f'2026-12-20 10:00:00 [Network] {PLAYER} sent 900000000 bytes (900 MB) <==== !upload'
TASK = ('2026-12-20 11:00:00 [Persistence] task \\Microsoft\\Windows\\Demo\\Old: '
        'leftover in the registry (no task file, no task data) <==== !task-deleted')
TIMES = f'2026-12-20 12:00:00 [STP] {TOOL} [unsigned] => set: created 2020-01-01 00:00:00 <==== !timestomped'
LOLBIN = f'2026-12-20 12:30:00 [PF] {TOOL} <==== !lolbin'
COMMENT = ('(~ at the end of a line = on trial: a new whitelist rule would hide it, the finding still counts. '
           'Marked lines in this log: roblox-upload (1))')
LOG = '\n'.join([
    '==================== Spor 0.25.0 - forensic triage log =============================================',
    'Created:   2026-12-28 07:49:03 UTC (local time 08:49, UTC+01:00)',
    '',
    '==================== SUMMARY - flagged items; details in the sections below ========================',
    UPLOAD, TASK, TIMES, COMMENT,
    '',
    '==================== TIMELINE - everything with a time, oldest first ====',
    UPLOAD, TIMES, LOLBIN,
    '',
    '==================== FILES - SHA256, signature and version of the files as they are on disk now ====',
    f'{PLAYER} => {"42" * 32}, signature valid; signer Roblox Corporation',
    f'{TOOL} => {"43" * 32}, signature unsigned',
    '',
    '==================== End of log. Scan took 9.9 s ====',
])
FLAGGED = (UPLOAD, TASK, TIMES, LOLBIN)


def marked(text):
    return '\n'.join(line + MARK if line in FLAGGED else line for line in text.split('\n'))


def lines_of(result):
    """The lines of a highlighted log, in order."""
    return [line for section in result.sections
            for line in ([section.header] if section.header else []) + section.lines]


def classes(line, text=LOG):
    """{token text: class} of `line` in the highlighted log."""
    result = highlight_log('Spor', text)
    no = text.split('\n').index(line)
    return {token: cls for cls, token in lines_of(result)[no].tokens}


class TrialMarkTests(SimpleTestCase):
    def test_the_mark_is_a_dim_token_and_changes_no_colour(self):
        for line in FLAGGED:
            with self.subTest(line=line):
                got = classes(line + MARK, marked(LOG))
                self.assertEqual(got.pop(MARK), 'hl-dim')
                self.assertEqual(got, classes(line))
        self.assertEqual(classes(UPLOAD + MARK, marked(LOG))['<==== !upload'], 'hl-sev-hint')

    def test_lines_keep_their_text_with_windows_line_ends(self):
        text = marked(LOG).replace('\n', '\r\n')
        result = highlight_log('Spor', text)
        self.assertEqual('\n'.join(''.join(token for _cls, token in line.tokens) for line in lines_of(result)), text)

    def test_the_summary_box_counts_marked_lines_alike(self):
        plain, mark = highlight_log('Spor', LOG), highlight_log('Spor', marked(LOG))
        self.assertEqual(mark.summary, plain.summary)
        self.assertEqual(mark.stats, plain.stats)
        self.assertEqual(len(mark.summary), 3)   # the trial's comment is no item

    def test_ratings_and_looked_up_files_are_the_same(self):
        plain, mark = compute('spor', LOG), compute('spor', marked(LOG))
        self.assertEqual(mark.codes, plain.codes)
        self.assertEqual(extract_file_hashes('Spor', marked(LOG)), extract_file_hashes('Spor', LOG))

    def test_a_marked_normal_flag_makes_no_file_suspicious(self):
        text = '\n'.join(line for line in LOG.split('\n') if line != TIMES)
        self.assertEqual(extract_file_hashes('Spor', marked(text)), extract_file_hashes('Spor', text))

    def test_a_rule_of_a_marked_line_is_the_rule_of_the_line(self):
        for line in FLAGGED:
            self.assertEqual(parse_rule_for_line(line + MARK, ClassificationRule.STATUS_CLEAN, log_type='Spor'),
                             parse_rule_for_line(line, ClassificationRule.STATUS_CLEAN, log_type='Spor'))

    def test_a_marked_history_row_has_no_tilde_flag(self):
        head = '--- PowerShell console history: [anna] ConsoleHost_history.txt ---'
        row = '3 [suspicious] iwr example.test <==== !suspicious'
        text = LOG.replace('==================== FILES', f'==================== CLICKFIX - Run dialog ====\n{head}\n{row}\n\n'
                                                           '==================== FILES')
        self.assertEqual(compute('spor', text.replace(row, row + MARK)).codes, compute('spor', text).codes)

    def test_a_commands_own_tilde_stays(self):
        # Spor before 0.10.0 did not quote a command that ends in " ~".
        head = '--- PowerShell console history: [anna] ConsoleHost_history.txt ---'
        text = LOG.replace('==================== FILES', '==================== CLICKFIX - Run dialog ====\n'
                           f'{head}\n3 [last] cd ~\n4 [last] cd\n\n==================== FILES')
        index = build('spor', text.split('\n')).index
        self.assertEqual({key for key in index if key.startswith(PSCOMMAND_PREFIX)},
                         {f'{PSCOMMAND_PREFIX}anna|consolehost_history.txt|cd ~',
                          f'{PSCOMMAND_PREFIX}anna|consolehost_history.txt|cd'})
        self.assertNotIn(MARK, classes('3 [last] cd ~', text))


class RootTagsAddUpTests(SimpleTestCase):
    def test_every_combination_links_to_the_files_signed_with_it(self):
        for flags in ('!custom-root !new-root', '!custom-root !poses-as', '!custom-root !new-root !poses-as',
                      '!new-root', '!root-cert'):
            for mark in ('', MARK):
                with self.subTest(flags=flags, mark=mark):
                    links = self_links('spor-cert', CERT_LOG.replace('!custom-root', flags + mark))
                    self.assertEqual(linked(links, MINER_NO),
                                     {SUMMARY_NO: MATCH_CERTIFICATE, ROOT_NO: MATCH_CERTIFICATE})
                    entry = next(e for e in links[str(MINER_NO)] if e['line_no'] == ROOT_NO)
                    self.assertEqual(entry['flags'], flags.split())

    def test_tiers(self):
        self.assertEqual(sl.flag_tier('!custom-root'), 'info')
        self.assertEqual(sl.flag_tier('!new-root'), 'strong')
        self.assertEqual(sl.worst_tier(['!custom-root', '!new-root']), 'strong')

    def test_each_tag_has_its_colour_and_the_worst_colours_the_marker(self):
        text = CERT_LOG.replace('!custom-root', '!custom-root !new-root')
        result = highlight_log('Spor', text)
        for no in (SUMMARY_NO, ROOT_NO):
            got = {token: cls for cls, token in lines_of(result)[no - 1].tokens}
            self.assertEqual((got['<===='], got['!custom-root'], got['!new-root']),
                             ('hl-sev-w', 'hl-sev-hint', 'hl-sev-w'))
        self.assertEqual([item.severity for item in result.summary], ['w'])
        self.assertEqual([item.severity for item in highlight_log('Spor', CERT_LOG).summary], ['i'])
