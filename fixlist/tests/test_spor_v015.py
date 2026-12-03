"""Spor 0.15.0 log shapes (December 2026 feed review): PERSISTENCE "TypeLib
registrations" ([typelib] key, the library on a "target:" line with the
flags) and "PowerShell profiles" ([ps-profile] file, "command:" lines),
DEFENDER's "[setting]" row of HideExclusionsFromLocalAdmins in FRST's
registry value shape, the new flags' tiers; and the flag tiers kept in step
with Spor's own lists (tools/Spor/src/Rules.cs, when the source is there)."""

import re
from pathlib import Path

from django.test import SimpleTestCase

from .. import spor_extractors as se
from .. import spor_log
from ..correlation_keys import line_keys, registry_value_key
from ..correlations.spor_self import self_links
from ..correlations.spor_source import spor_log_entries
from . import spor7_sample as sample

SCT = sample.TYPELIB_SCT
PS1 = 'C:\\ProgramData\\fegilnca\\kszqhvtp.ps1'
PROFILE = 'C:\\Users\\Ann\\Documents\\WindowsPowerShell\\Microsoft.PowerShell_profile.ps1'
KEY = 'HKU\\Ann\\Software\\Classes\\TypeLib\\{EAB22AC0-30C1-11CF-A7EB-0000C05BAE0B}\\1.0\\0\\win32'
DEFENDER_KEY = 'HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender'
SETTING = f'{DEFENDER_KEY}: [HideExclusionsFromLocalAdmins] 1'
FRST_SETTING = f'{DEFENDER_KEY}: [HideExclusionsFromLocalAdmins] Restriction <==== ATTENTION'

SPOR = '\n'.join([
    '==================== Spor 0.15.0 - forensic triage log ==============================================',
    'Created:   2026-12-03 10:00:00 UTC (local time 11:00, UTC+01:00)',
    'Users:     Ann',
    '',
    '==================== SUMMARY - flagged items; details in the sections below ========================',
    '',
    f'2026-11-20 08:00:00 [Persistence] TypeLib {KEY} = {SCT} [unsigned] => script: moniker (runs a scriptlet) <==== !typelib-hijack',
    f'2026-11-20 08:01:00 [Persistence] PowerShell profile {PROFILE} => 1 line that run code <==== !ps-profile',
    f'    command: & {PS1}',
    f'2026-11-20 08:03:00 [Defender] Defender exclusions hidden from administrators => {SETTING} <==== !hidden-exclusions',
    '',
    '==================== PERSISTENCE - Run keys, services, scheduled tasks, Startup folders, WMI, with times ====',
    '--- TypeLib registrations: a script or URL, a per-user override, per-user ones written in the time window ---',
    '(line: changed [kind] key <==== flags)',
    '',
    f'2026-11-20 08:00:00 [typelib] {KEY} <==== !typelib-hijack',
    f'    target: {SCT} [unsigned] => as written script:{SCT} <==== !typelib-hijack',
    '    why: script: moniker (runs a scriptlet); a script, not a type library',
    '--- PowerShell profiles (run at every PowerShell start) ---',
    '(line: changed [kind] file [status] <==== flags)',
    '',
    f'2026-11-20 08:01:00 [ps-profile] {PROFILE} [unsigned] <==== !ps-profile',
    f'    command: & {PS1}',
    '',
    '==================== DEFENDER - detections, setting changes, cloud lookups (MPLog), cleared event logs ====',
    '--- Defender exclusions (current) ---',
    '(line: time [kind] exclusion <==== flags)',
    '',
    f'2026-11-20 08:03:00 [setting] {SETTING} <==== !hidden-exclusions',
    '',
    '==================== FILES - SHA256, signature and version of the files as they are on disk now ====',
    '',
    f'{SCT} => {"11" * 32}, signature unsigned',
    f'{PROFILE} => {"33" * 32}, signature unsigned',
    '',
    '==================== End of log. Scan took 9.9 s ====',
])
LINES = SPOR.split('\n')


def no_of(prefix):
    return next(no for no, text in enumerate(LINES, start=1) if text.strip().startswith(prefix))


class TierTests(SimpleTestCase):
    def test_the_new_flags_are_strong(self):
        for flag in ('!typelib-hijack', '!ps-profile', '!hidden-vm', '!hidden-exclusions', '!app-control-policy'):
            self.assertEqual(spor_log.flag_tier(flag), 'strong', flag)

    def test_a_task_leftover_is_context(self):
        self.assertEqual(spor_log.flag_tier('!task-leftover'), 'info')


def _spor_set(source, name):
    """The flags of a `static readonly HashSet<string> <name> = new ... { ... }` in Rules.cs."""
    m = re.search(r'HashSet<string> ' + name + r'\s*=\s*new HashSet<string>\s*\{(.*?)\};', source, re.S)
    return set(re.findall(r'"(![a-z-]+)"', m.group(1))) if m else None


class SporTiersInStepTests(SimpleTestCase):
    """Spor's context and hint flags (Rules.Info, Rules.Hints) are FenrisHub's
    INFO_FLAGS / HINT_FLAGS. Spor's source is its own repository under
    tools/Spor, not deployed: skipped without it."""
    RULES = Path(__file__).resolve().parents[2] / 'tools' / 'Spor' / 'src' / 'Rules.cs'

    def setUp(self):
        if not self.RULES.exists():
            self.skipTest('Spor source not present')
        self.source = self.RULES.read_text(encoding='utf-8')

    def test_context_flags(self):
        info = _spor_set(self.source, 'Info')
        self.assertTrue(info)
        self.assertEqual(info - spor_log.INFO_FLAGS, set())

    def test_hint_flags(self):
        # Rules.Hints names two of its flags by constant: the literal ones must be hints here
        hints = _spor_set(self.source, 'Hints') or set()
        self.assertEqual(hints - spor_log.HINT_FLAGS, set())


class TypeLibTests(SimpleTestCase):
    def test_the_entry_is_the_library_not_the_user(self):
        entry = se.parse_block([line.strip() for line in sample.TYPELIB_BLOCK])
        self.assertEqual(entry.entry_type, 'spor_typelib')
        self.assertEqual(entry.name, '{eab22ac0-30c1-11cf-a7eb-0000c05bae0b}\\1.0\\0\\win32')
        self.assertTrue(entry.filepath.lower().endswith('\\fegilnca\\fveixinb.sct'))
        self.assertTrue(entry.file_not_signed)
        other = [line.strip().replace('HKU\\Bob\\', 'HKU\\Ann\\') for line in sample.TYPELIB_BLOCK]
        self.assertEqual(se.parse_block(other), entry)

    def test_a_url_library(self):
        entry = se.parse_block([
            f'2026-11-20 08:00:00 [typelib] {KEY} <==== !typelib-hijack',
            'target: https://example.com/x.sct => as written script:https://example.com/x.sct <==== !typelib-hijack',
        ])
        self.assertEqual((entry.filepath, entry.arguments), ('', 'https://example.com/x.sct'))

    def test_not_a_typelib_key(self):
        self.assertIsNone(se.parse_block(['2026-11-20 08:00:00 [typelib] HKU\\Ann\\Software\\Classes\\CLSID\\{x}']))

    def test_the_library_links_its_summary_and_files_line(self):
        links = self_links('spor', SPOR)
        target = no_of(f'target: {SCT}')
        found = {entry['line_no'] for entry in links.get(str(target), ())}
        self.assertIn(no_of(f'{SCT} => '), found)
        self.assertIn(no_of('2026-11-20 08:00:00 [Persistence] TypeLib'), found)

    def test_the_target_line_carries_the_flag(self):
        [mention] = [m for m in spor_log.iter_mentions(LINES) if m.role == 'target']
        self.assertEqual((mention.path, mention.flags), (SCT, ['!typelib-hijack']))


class ProfileTests(SimpleTestCase):
    def test_a_profile_line_is_about_its_file(self):
        no = no_of(f'2026-11-20 08:01:00 [ps-profile] {PROFILE}')
        [item] = [m for m in spor_log.iter_mentions(LINES) if m.line_no == no and m.role == 'item']
        self.assertEqual((item.path, item.flags), (PROFILE, ['!ps-profile']))
        self.assertIn(['command', f'& {PS1}'], item.extra)

    def test_no_parsed_entry_but_its_path(self):
        # a file path rule on the profile matches; there is no spor_* type of its own
        self.assertIsNone(se.parse_block([f'2026-11-20 08:01:00 [ps-profile] {PROFILE} [unsigned] <==== !ps-profile']))
        self.assertEqual(se.line_path(f'2026-11-20 08:01:00 [ps-profile] {PROFILE} [unsigned] <==== !ps-profile'),
                         se.line_path(f'{PROFILE} => {"33" * 32}'))


class DefenderSettingTests(SimpleTestCase):
    def test_frst_and_spor_spell_the_same_value(self):
        key = registry_value_key(SETTING)
        self.assertEqual(key, 'regval:windows defender|hideexclusionsfromlocaladmins')
        self.assertIn((key, 'registry'), line_keys({'line': FRST_SETTING}))

    def test_the_spor_row_and_its_summary_line_are_indexed_under_it(self):
        index = {}
        spor_log_entries('u1', LINES, index)
        entries = index['regval:windows defender|hideexclusionsfromlocaladmins']
        row, summary = no_of('2026-11-20 08:03:00 [setting]'), no_of('2026-11-20 08:03:00 [Defender]')
        self.assertEqual({(e['line_no'], e['section']) for e in entries},
                         {(row, spor_log.SECTION_DEFENDER), (summary, spor_log.SECTION_SUMMARY)})
        self.assertTrue(all(e['flags'] == ['!hidden-exclusions'] for e in entries))
        # the entry's text is the line as written
        self.assertTrue(next(e for e in entries if e['line_no'] == row)['text'].startswith('2026-11-20 08:03:00 [setting]'))

    def test_the_summary_line_links_the_row(self):
        links = self_links('spor', SPOR)
        found = {entry['line_no'] for entry in links.get(str(no_of('2026-11-20 08:03:00 [Defender]')), ())}
        self.assertIn(no_of('2026-11-20 08:03:00 [setting]'), found)

    def test_an_exclusion_is_not_a_setting(self):
        self.assertIsNone(se.parse_block([f'2026-11-20 08:03:00 [setting] {SETTING} <==== !hidden-exclusions']))
