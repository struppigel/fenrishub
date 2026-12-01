"""Spor 0.14.0: PATCHED APPS (a patched Discord index.js, a client mod, an
Electron app.asar with its program): the section's lines are mentions with
their paths and flags, "content:" and "urls:" are details, "program:" is the
app's program, and timeline and SUMMARY lines keep the grammar."""

from django.test import SimpleTestCase

from .. import spor_extractors as se, spor_log

USER = 'C:\\Users\\anna'
CORE = USER + '\\AppData\\Local\\Discord\\app-1.0.9267\\modules\\discord_desktop_core-1\\discord_desktop_core'
INDEX = CORE + '\\index.js'
INDEX_BD = USER + '\\AppData\\Local\\DiscordPTB\\app-1.0.1100\\modules\\discord_desktop_core-1\\discord_desktop_core\\index.js'
BD = USER + '\\AppData\\Roaming\\BetterDiscord\\data\\betterdiscord.asar'
APP = USER + '\\AppData\\Local\\exodus\\app-25.13.3'
ASAR = APP + '\\resources\\app.asar'
EXE = APP + '\\Exodus.exe'
RES = USER + '\\AppData\\Local\\Discord\\app-1.0.9271\\resources'
ASAR_DIR = RES + '\\app.asar'
APP_DIR = RES + '\\app'
CONTENT = "const querystring = require('querystring'); const http = require('http'); module.exports = require('./core.asar');"
URLS = 'http://127.0.0.1:61000/x, https://example.com/api/v9/users/@me'
INDEX_DETAILS = '48211 bytes; 1204 lines; created 2026-10-30 18:02:11; expected the one core.asar line'
ASAR_DETAILS = ('118823445 bytes; wallet app; modified 41 days after the program; '
                'modified after the last install (2026-10-11 07:40:02)')

SPOR = '\n'.join([
    '==================== Spor 0.14.0 - forensic triage log =============================================',
    'Created:   2026-11-30 10:53:15 UTC (local time 10:53, UTC+00:00)',
    'Users:     anna',
    'Times:     UTC, except created and modified in FILES (local time of this PC, as FRST shows them)',
    '',
    '==================== SUMMARY - flagged items; details in the sections below ========================',
    '(line: time [from] item [status] => details <==== flags)',
    '',
    f'2026-11-21 09:12:40 [timeline PAT] {INDEX} => {INDEX_DETAILS} <==== !patched-app',
    f'    content: {CONTENT}',
    f'    urls: {URLS}',
    f'2026-11-21 09:15:02 [timeline PAT] {ASAR} => {ASAR_DETAILS} <==== !patched-app',
    f'    program: {EXE}',
    '',
    '==================== TIMELINE - last 30 days, oldest first =========================================',
    '(line: time [sources] item [status] => details <==== flags)',
    '',
    f'2026-11-02 18:00:01 [PAT] {INDEX_BD} => 152 bytes; 2 lines; created 2026-10-30 18:02:11; client mod BetterDiscord (one loader line)',
    f'    script: {BD} => 2026-11-02 18:00:00; 3145728 bytes',
    f'2026-11-21 09:12:40 [PAT] {INDEX} => {INDEX_DETAILS} <==== !patched-app',
    f'    content: {CONTENT}',
    f'    urls: {URLS}',
    f'2026-11-21 09:15:02 [PAT] {ASAR} => {ASAR_DETAILS} <==== !patched-app',
    f'    program: {EXE}',
    '',
    '==================== PATCHED APPS - chat and wallet apps whose code was changed, found without other evidence',
    '(Checked 3 Discord index.js files in 1 profile: 1 as installed (the one core.asar line).)',
    '',
    '--- Discord index.js ---',
    "(Discord's index.js is the one line module.exports = require('./core.asar'); anything more is code someone added (token stealers).)",
    '(line: modified file [status] => details <==== flags)',
    '',
    f'2026-11-02 18:00:01 {INDEX_BD} => 152 bytes; 2 lines; created 2026-10-30 18:02:11; client mod BetterDiscord (one loader line)',
    f'    script: {BD} => 2026-11-02 18:00:00; 3145728 bytes',
    f'2026-11-21 09:12:40 {INDEX} => {INDEX_DETAILS} <==== !patched-app',
    f'    content: {CONTENT}',
    f'    urls: {URLS}',
    '(Checked 4 Electron apps (1 with an ASAR integrity resource): 3 as installed.)',
    '',
    '--- Electron apps (app.asar) ---',
    '(line: modified file [status] => details <==== flags)',
    '',
    f'2026-11-21 09:15:02 {ASAR} => {ASAR_DETAILS} <==== !patched-app',
    f'    program: {EXE}',
    f'2026-11-22 10:00:00 {ASAR_DIR}\\ => app.asar is a folder, not an archive; original kept as _app.asar; '
    'a resources\\app folder next to it (Electron loads it first) <==== !patched-app',
    f'    folder: {APP_DIR}\\',
    '(Took 0.4 s.)',
    '',
    '==================== FILES - hashes, signatures and versions =======================================',
    '',
])
LINES = SPOR.split('\n')


def no_of(text, start=0):
    return next(no for no, line in enumerate(LINES, start=1) if no > start and text in line)


PATCHED_AT = no_of('==================== PATCHED APPS')


class SporPatchedAppsTests(SimpleTestCase):
    def mentions(self):
        return [m for m in spor_log.iter_mentions(LINES) if m.section == spor_log.SECTION_PATCHED]

    def test_a_patched_index_js_is_a_flagged_mention_with_its_details(self):
        items = {m.path: m for m in self.mentions() if m.role == 'item'}
        self.assertEqual(set(items), {INDEX, INDEX_BD, ASAR, ASAR_DIR})
        index = items[INDEX]
        self.assertEqual(index.flags, ['!patched-app'])
        self.assertEqual(index.subsection, 'Discord index.js')
        self.assertEqual(dict(index.extra), {'content': CONTENT, 'urls': URLS})
        self.assertEqual(spor_log.worst_tier(index.flags), 'strong')
        self.assertEqual(items[INDEX_BD].flags, [])

    def test_a_client_mods_file_and_an_apps_program_are_their_own_mentions(self):
        subs = {m.path: m for m in self.mentions() if m.role != 'item'}
        self.assertEqual(subs[BD].role, 'script')
        self.assertEqual(subs[BD].parent_line, no_of(INDEX_BD, PATCHED_AT))
        self.assertEqual(subs[EXE].role, 'program')
        self.assertEqual(subs[EXE].parent_line, no_of(ASAR + ' =>', PATCHED_AT))

    def test_an_app_asar_folder_and_a_resources_app_folder_key_like_folders(self):
        mentions = self.mentions()
        folder = next(m for m in mentions if m.role == 'item' and m.path == ASAR_DIR)
        self.assertTrue(folder.folder)   # flagged: speaks for its files
        app = next(m for m in mentions if m.role == 'folder')
        self.assertEqual(app.path, APP_DIR)
        self.assertEqual(app.parent_line, no_of(ASAR_DIR + '\\ =>', PATCHED_AT))

    def test_summary_and_timeline_lines_keep_the_grammar(self):
        items = {item.item: item for _no, item in spor_log.iter_summary_items(LINES)}
        self.assertEqual(items[INDEX].tags, 'timeline PAT')
        self.assertEqual(items[INDEX].flags, ['!patched-app'])
        self.assertEqual(items[ASAR].flags, ['!patched-app'])
        evidence = {e.path: e for e in spor_log.iter_timeline_evidence(LINES)}
        self.assertEqual(evidence[INDEX].sources, 'PAT')
        self.assertEqual(evidence[ASAR].sources, 'PAT')

    def test_file_path_rules_see_the_patched_file(self):
        line = LINES[no_of(INDEX + ' =>', PATCHED_AT) - 1].strip()
        self.assertEqual(se.line_path(line), INDEX)
        self.assertEqual(se.line_path(f'program: {EXE}'), EXE)
