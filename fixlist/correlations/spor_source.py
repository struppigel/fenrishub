"""What a Spor log says, as correlation entries: Defender detections, file
facts (FILES, AMCACHE FILES), mentions in the module sections (under their
path and persistence name), SOFTWARE facts and timeline evidence."""

import logging
import ntpath
import re
from dataclasses import dataclass, field

from .. import spor_log
from ..correlation_keys import (
    argument_paths, identity_key, is_host_program, is_path_key, msi_key, registry_value_key, registry_value_key_in,
    software_keys,
)
from ..file_hashes import normalized_path
from ..log_highlighting import defender_severity
from ..log_types import LOG_TYPE_SPOR
from ..models import UploadedLog
from .collector import MAX_RELATED_PER_LINE
from .entries import (
    _add_defender_entries, _add_folder_entry, _add_path_entry, _file_info_entry, _mention_entry, _plain_mention,
    evidence_severity, file_name,
)

logger = logging.getLogger(__name__)


# A FILES "<name> <value>" part -> the file_info key it is stored under.
_FILES_FACT_KEYS = {
    'signature': 'signature', 'signer': 'signer', 'thumbprint': 'thumbprint', 'note': 'note',
    'file version': 'version', 'description': 'description', 'product': 'product', 'company': 'company',
    'original name': 'original_name', 'amcache sha1': 'sha1', 'md5': 'md5', 'size': 'size',
    'created': 'created', 'modified': 'modified',
}


def _spor_file_infos(upload_id, lines):
    """(path, file_info entry) of a Spor log's FILES and AMCACHE FILES lines."""
    for parsed in spor_log.iter_file_lines(lines):
        facts = {_FILES_FACT_KEYS[name]: value for name, value in parsed.details.items() if name in _FILES_FACT_KEYS}
        if 'signature' in facts:
            facts['signature'] = parsed.signature
        sha1 = facts.pop('sha1', '')
        md5 = facts.pop('md5', '')
        value = parsed.hash
        hashes = {'sha256': value if len(value) == 64 else '', 'md5': value if len(value) == 32 else md5,
                  'sha1': value if len(value) == 40 else sha1}
        if parsed.status:
            facts['file_status'] = parsed.status
        bad = parsed.signature in spor_log.BAD_SIGNATURES or spor_log.is_bad_signature(parsed.status)
        yield parsed.path, _file_info_entry(upload_id, LOG_TYPE_SPOR, parsed.line_no, parsed.path, 'spor_files', facts,
                                            hashes, 'w' if bad else '')
    for line_no, path, sha1 in spor_log.iter_amcache_files(lines):
        yield path, _file_info_entry(upload_id, LOG_TYPE_SPOR, line_no, path, 'spor_amcache', {}, {'sha1': sha1})


SOFTWARE_ROLES = {'uninstall': 'uninstall entry', 'installer': 'installer event', 'cached': 'cached package',
                  'package': 'package'}


def _software_entries(upload_id, lines, index):
    """Spor's SOFTWARE facts: an Uninstall entry under its key (Addition's
    Installed Programs line) and its install folder; a Windows Installer
    event under its MSI product code; a cached Windows Installer package
    under its product code and install folder; a Store / MSIX package under its folder
    (Addition's Packages line, and the files inside)."""
    for fact in spor_log.iter_software(lines):
        details = fact.details
        entry = {
            'kind': 'mention', 'upload_id': upload_id, 'log_type': LOG_TYPE_SPOR, 'line_no': fact.line_no,
            'section': spor_log.SECTION_SOFTWARE, 'subsection': fact.subsection[:160], 'time': fact.time,
            'tags': fact.tags[:80], 'text': fact.text[:300], 'role': SOFTWARE_ROLES[fact.kind], 'parent': '',
            'file_status': fact.status, 'flags': fact.flags[:10], 'extra': fact.extra[:spor_log.MAX_EXTRA],
            # Packages by their full name: not every operation names the app.
            'severity': evidence_severity(fact.flags, fact.status),
            'file': (details.get('package') or fact.name)[:120],
        }
        if fact.kind == 'uninstall':
            # Its Uninstall key only: the Windows Installer events stand for
            # the MSI product code.
            for key in software_keys(details.get('key', '')):
                if key.startswith('uninstall:'):
                    index.setdefault(key, []).append(entry)
            if details.get('folder'):
                _add_folder_entry(index, details['folder'], entry)
        elif fact.kind in ('installer', 'cached'):
            key = msi_key(details.get('product code', ''))
            if key:
                index.setdefault(key, []).append(entry)
            if fact.kind == 'cached':
                # one "folder:" line per install folder and profile (unfold joins them, the details keep the first)
                folders = [value for key, value in fact.extra if key == 'folder'] or [details.get('folder', '')]
                for folder in dict.fromkeys(f.strip() for f in folders if f and f.strip()):
                    _add_folder_entry(index, folder, entry)
        elif details.get('folder'):
            _add_folder_entry(index, details['folder'], entry)


def _spor_entries(upload_ids, index, spor_logs=None, facts=None):
    """What the related Spor logs say (build), merged into `index`. (Their
    FILES hashes are hash rows too: _hash_entries; sources.merge_same_line
    makes one entry of the two.) Keeps (upload_id, lines, known paths) of
    each in `spor_logs` when given, for their timeline events
    (_spor_timeline_events), and their SporFacts in `facts` {upload_id: ...}
    for the links forward.py adds through them."""
    for upload in UploadedLog.objects.filter(pk__in=upload_ids, log_type=LOG_TYPE_SPOR).only('pk', 'upload_id', 'content'):
        lines = (upload.content or '').split('\n')
        known = spor_log.known_paths(lines)
        if spor_logs is not None:
            spor_logs.append((upload.upload_id, lines, known))
        try:
            found = build(upload.upload_id, lines, known)
        except Exception:
            # One odd Spor log costs its own entries, never the other logs' of the case.
            logger.exception('Reading Spor log %s for correlations failed', upload.upload_id)
            continue
        if facts is not None:
            facts[upload.upload_id] = found
        for key, entries in found.index.items():
            index.setdefault(key, []).extend(entries)


# Sections whose lines name a registry value in FRST's shape (Spor 0.15.0).
_SETTING_SECTIONS = frozenset({spor_log.SECTION_DEFENDER, spor_log.SECTION_SUMMARY, spor_log.SECTION_TIMELINE})
# The flag of a hidden-exclusions line: Spor 0.15.0's own, Spor 0.16.0's merged one.
HIDDEN_EXCLUSIONS_FLAGS = frozenset({'!hidden-exclusions', '!defender-tampered'})


def _registry_setting_entries(upload_id, lines, index, known):
    """Spor 0.15.0: a registry value in FRST's shape ("HKLM\\...\\Windows
    Defender: [HideExclusionsFromLocalAdmins] 1"): the DEFENDER "[setting]"
    row, and the SUMMARY and TIMELINE lines that repeat it, under the
    `regval:` key FRST's line of the same value has."""
    for line_no, title, item in spor_log.iter_section_items(lines, known, skip=frozenset({spor_log.SECTION_LEGEND})):
        if title not in _SETTING_SECTIONS:
            continue
        if title == spor_log.SECTION_DEFENDER:
            key = registry_value_key(item.item) if item.tag_list == ['setting'] else ''
        else:
            # Spor 0.16.0 merged !hidden-exclusions into !defender-tampered; only a
            # line that writes a registry value in FRST's shape has a key.
            key = registry_value_key_in(item.text) if HIDDEN_EXCLUSIONS_FLAGS.intersection(item.flags) else ''
        if not key:
            continue
        text, extra = spor_log.as_written(lines, line_no)
        entry = _plain_mention(upload_id, LOG_TYPE_SPOR, line_no, text, 'registry', file=key.split('|', 1)[1],
                               section=title, time=item.time, tags=item.tags, extra=extra)
        entry['flags'] = item.flags[:10]
        entry['severity'] = evidence_severity(item.flags, '')
        index.setdefault(key, []).append(entry)


# USB DRIVES sub-lines that name a file the item line starts: "target:" (what
# autorun.inf runs), "argument file:" (a worm's hidden copy, named relative to
# the drive in a shortcut's arguments), "item list target:", "icon file:".
_USB_FILE_SUB_KEYS = frozenset({'target', 'argument file', 'item list target', 'icon file'})


def spor_log_entries(upload_id, lines, index, known=None, usb_files=None, loaded_files=None):
    """What one Spor log says, into `index` ({key: [entry]}): Defender
    detections, file facts (FILES, AMCACHE FILES), mentions in the module
    sections (under their path and persistence name), SOFTWARE facts and
    timeline evidence. Pure: the log's lines only (spor_self.py reads a
    log's own lines with it too). `usb_files` (a list) gets (item line no,
    key) of the files USB DRIVES sub-lines name (_USB_FILE_SUB_KEYS);
    `loaded_files` (a list) gets (program line no, key, sub-line no) of
    PREFETCH's "loaded:" sub-lines."""
    if known is None:
        known = spor_log.known_paths(lines)
    _add_defender_entries(index, upload_id, LOG_TYPE_SPOR, spor_log.iter_defender_detections(lines))
    for path, entry in _spor_file_infos(upload_id, lines):
        _add_path_entry(index, path, entry)
    for mention in spor_log.iter_mentions(lines, known):
        entry = _mention_entry(upload_id, LOG_TYPE_SPOR, mention)
        if mention.folder and mention.section in (spor_log.SECTION_USB, spor_log.SECTION_DROPS):
            # A worm's hidden folder on a drive, a flagged loader project
            # folder: speaks for the files inside (not a broad one, e.g. a
            # hidden C:\ProgramData in the root listing).
            _add_folder_entry(index, mention.path, entry)
        else:
            _add_path_entry(index, mention.path, entry)
        if (usb_files is not None and mention.parent_line and mention.role in _USB_FILE_SUB_KEYS
                and mention.section == spor_log.SECTION_USB):
            key = _path_key(mention.path)
            if key and is_path_key(key) and not is_host_program(key):
                usb_files.append((mention.parent_line, key))
        if (loaded_files is not None and mention.parent_line and mention.role == 'loaded'
                and mention.section == spor_log.SECTION_PREFETCH):
            key = _path_key(mention.path)
            if key and is_path_key(key) and not is_host_program(key):
                loaded_files.append((mention.parent_line, key, mention.line_no))
        if mention.identity:
            # A persistence entry under its name too: an FRST Run / service /
            # task line whose program differs or is gone still finds it.
            key = identity_key(*mention.identity)
            if key:
                index.setdefault(key, []).append(entry)
    _software_entries(upload_id, lines, index)
    _registry_setting_entries(upload_id, lines, index, known)
    for evidence in spor_log.iter_timeline_evidence(lines, known):
        key = _path_key(evidence.path)
        if not key:
            continue
        entry = {
            'kind': 'evidence',
            'upload_id': upload_id,
            'log_type': LOG_TYPE_SPOR,
            'line_no': evidence.line_no,
            'time': evidence.time,
            'sources': evidence.sources[:80],
            # Not `status`: the API gives every entry its status letter under that name.
            'file_status': evidence.file_status,
            'details': evidence.details[:200],
            # Spor 0.7.0+: its "from:", "page:", ... sub-lines, as written.
            'extra': evidence.extra[:spor_log.MAX_EXTRA],
            'flags': evidence.flags[:10],
            'severity': evidence_severity(evidence.flags, evidence.file_status),
            'file': file_name(evidence.path),
        }
        if spor_log.is_new_folder(evidence.path, evidence.details):
            # Spor 0.23.0: a new random-named folder speaks for the files inside.
            entry['folder'] = True
        index.setdefault(key, []).append(entry)


# ---------------------------------------------------------------------------
# What the links within a Spor log add to its index (spor_self.py, and FRST
# lines through forward.py)
# ---------------------------------------------------------------------------

# A file named by its bare name in a line's details: it is in the folder of
# the line's own file ("side-loads providers.dll", "loaded by host.exe").
_BARE_NAME_RE = re.compile(
    r'(?:side-loads|loaded by|forwards to|imported by) ([^\s;,()\\/:"<>|]{1,120}\.[A-Za-z0-9]{1,5})(?=[\s;,()]|$)'
)
# Sections whose lines name no other files in their details.
_NO_DETAIL_SECTIONS = frozenset({spor_log.SECTION_FILES, spor_log.SECTION_AMCACHE_FILES})


def _path_key(path):
    r"""The key of a file or folder a Spor line names: a folder without its
    trailing backslash ("E:\x\" keys like "E:\x", like FRST's folders)."""
    return normalized_path(spor_log.folder_path(path))


def _item_severity(item):
    """The severity of an item line: its Defender threat's, else its flags'
    and signature's (case_correlations.evidence_severity)."""
    threat = spor_log.defender_threat(item.item)
    if threat:
        return defender_severity(threat)
    return evidence_severity(item.flags, item.status)


def _main_key(item, known=None, volumes=None):
    """The key of the file an item line is about, '' for none: the Defender
    detection's file, the item, else the first file the item names
    (_text_path: "service installed: X: C:\\Program Files\\x.exe")."""
    if spor_log.defender_threat(item.item):
        paths = spor_log.defender_paths(item.rest, volumes)
        return normalized_path(paths[0]) if paths else ''
    if spor_log.is_path(item.item):
        return _path_key(item.item)
    path = _text_path(item.item, known)
    if path:
        return _path_key(path)
    found = argument_paths(item.item)
    return found[0] if found else ''


# Where a path starts in a SUMMARY finding's text ("service installed: X: C:\...",
# "DLL side-loading: C:\...", "invalid signature: \\?\C:\..."), and how a path
# with blanks ends there when FILES does not list it: at a file's extension or a
# folder's backslash before " (", two blanks, ", " / "; ", " => " or the end;
# a path in parentheses also at the closing one ("16 incoming connections
# (C:\...\Connections_incoming.txt)"), not one of a list ("(now 2: C:\a, C:\b)").
_TEXT_PATH_START_RE = re.compile(r'(?:(?<=[\s(:])|^)(?:\\\\\?\\|\\\?\?\\)?[A-Za-z]:\\')
_TEXT_PATH_END_RE = re.compile(r'^(.+?(?:\.[A-Za-z0-9]{1,8}|\\))(?= \(|  |, |; | => |$)')
_TEXT_PATH_END_PAREN_RE = re.compile(r'^([^()]+?(?:\.[A-Za-z0-9]{1,8}|\\))(?=\)(?:[\s;,]|$))')


def _text_path(text, known=None):
    """The first file or folder path a SUMMARY finding's text names, '' for
    none: the longest FILES path (`known`, spor_log.known_paths) it starts
    with, else up to the file's extension or the folder's backslash."""
    m = _TEXT_PATH_START_RE.search(text or '')
    if not m:
        return ''
    rest = spor_log.strip_device_prefix(text[m.start():])
    if known:
        path = spor_log.resolve_item_path(rest, known)
        if path:
            return path
    end = None
    if m.start() > 0 and text[m.start() - 1] == '(':
        end = _TEXT_PATH_END_PAREN_RE.match(rest)
    end = end or _TEXT_PATH_END_RE.match(rest)
    return end.group(1) if end else ''


# SUMMARY findings and Autodetect lines about a persistence entry or an
# installed program, not (only) a file: "service installed: <name>: ...",
# "service <name> (auto): ...", "task \<name>: ..." (spor_log.finding_identity),
# "installed program X, key HKLM-x32\...\{GUID}", "... product code {GUID}".
_SOFTWARE_KEY_RE = re.compile(r'\bkey (HK[A-Z]{1,4}(?:-x32)?\\\.\.\.\\[^;,\r\n]{1,300}?)(?= => |; |, |$)')
_PRODUCT_CODE_RE = re.compile(r'\bproduct code (\{[0-9A-Fa-f-]{36}\})')
# TIMELINE task and service events: "task \<name> created" (details of a file's
# line, or the item of a line without one: "task \<name> created: <command>"),
# "service <name> installed" (likewise; "service <name> (auto) changed").
_TASK_EVENT_RE = re.compile(r'(?:^|; )task (\\.{1,300}?) (?:created|changed)(?=[;:]|$)')
_SERVICE_EVENT_RE = re.compile(r'(?:^|; )service (.{1,200}?)(?: \((?:[a-z ]{1,20}|\?)\))? (?:installed|changed)(?=[;:]|$)')


def _entry_keys(text):
    """The typed keys (svc: / task: / uninstall: / msi:) of a SUMMARY or
    Autodetect line's text."""
    keys = []
    finding = spor_log.finding_identity(text)
    if finding:
        key = identity_key(finding[0], finding[1])
        if key:
            keys.append(key)
    m = _SOFTWARE_KEY_RE.search(text)
    if m:
        keys.extend(sorted(software_keys(m.group(1))))
    m = _PRODUCT_CODE_RE.search(text)
    if m:
        key = msi_key(m.group(1))
        if key and key not in keys:
            keys.append(key)
    return keys


def _event_keys(item):
    """The typed keys of a TIMELINE task or service event ([TSK] / [SVC])."""
    tags = item.tags.split()
    keys = []
    if 'TSK' in tags:
        for text in (item.item, item.rest):
            m = _TASK_EVENT_RE.search(text)
            if m:
                keys.append(identity_key('task', m.group(1)))
                break
    if 'SVC' in tags:
        for text in (item.item, item.rest):
            m = _SERVICE_EVENT_RE.search(text)
            if m:
                keys.append(identity_key('svc', m.group(1)))
                break
    return [key for key in keys if key]


def _file_of(index, key):
    """The file name of a key as the log spells it (a folder's name when only
    folder lines name it; lowercased if unknown)."""
    for entry in sorted(index.get(key, ()), key=lambda entry: bool(entry.get('folder'))):
        if entry.get('file'):
            return entry['file']
    return ntpath.basename(key.rstrip('\\'))[:120]


# SUMMARY and TIMELINE sub-lines that name a file of their own (TIMELINE's
# "path:" / "script:" are evidence: iter_timeline_evidence): the first folder of
# a drop folder's group (Spor 0.8.0), a side-loaded DLL (0.8.1). Not a Defender
# detection's "file:" / "process:" items: they are details of their line (Spor
# 0.6 wrote them on it; both layouts link the same, test_spor_unfold). Spor
# 0.16.0 / 0.20.0: a ClickFix chain's "then: <time> [NEW] <path>" and a download
# tool's "near: <time> [NEW] <path>" (the files the chain dropped).
_SUMMARY_PATH_KEYS = frozenset({'group', 'dll', 'then', 'near'})


def _sub_path(key, value, known, profile):
    """The path a SUMMARY / TIMELINE sub-line names (_SUMMARY_PATH_KEYS), '' for none."""
    item = spor_log.split_item(value, known, profile)
    if not item.trusted:
        return ''
    return spor_log.folder_path(item.item) if key == 'group' else item.item


def _group_entries(upload_id, lines, known, index):
    """The sub-lines of SUMMARY and TIMELINE that name a file (_SUMMARY_PATH_KEYS:
    "group:", "dll:", "file:", ...) under that file, so the line they belong
    to and the file's other lines link up. The sections' own sub-lines are
    mentions (iter_mentions)."""
    profile = spor_log.user_profile(lines, known)
    for title, start, end in spor_log.iter_sections(lines):
        if title not in (spor_log.SECTION_SUMMARY, spor_log.SECTION_TIMELINE):
            continue
        parent = ''   # the item line above, split only when it has such a sub-line
        for at in range(start + 1, end):
            body = lines[at].rstrip('\r')
            sub = spor_log._sub_line(body)
            if sub is None:
                if body.strip() and not body[:1].isspace():
                    parent = body.strip()
                continue
            key, value = sub
            if key == 'command' and value and parent:
                _history_command_entry(upload_id, index, title, at + 1, body.strip(), value, parent, known, profile)
                continue
            if key not in _SUMMARY_PATH_KEYS or not value:
                continue
            path = _sub_path(key, value.strip(), known, profile)
            if not spor_log.is_path(path):
                continue
            owner = spor_log.split_item(parent, known, profile) if parent else None
            entry = _plain_mention(
                upload_id, LOG_TYPE_SPOR, at + 1, body.strip(), key, ntpath.basename(path.rstrip('\\')),
                section=title, time=owner.time if owner else '', tags=owner.tags if owner else '',
            )
            entry['parent'] = owner.item[:200] if owner else ''
            _add_path_entry(index, path, entry)


def _history_command_entry(upload_id, index, title, no, body, command, parent, known, profile):
    """A "command:" sub-line of a PowerShell history's SUMMARY / TIMELINE line
    under the command's key (_command_key), so CLICKFIX's rows of that command
    link to it. Other "command:" sub-lines are left alone."""
    owner = spor_log.split_item(parent, known, profile)
    key = _command_key(_history_of(parent, owner.tag_list if owner else ()), command)
    if not key:
        return
    entry = _plain_mention(upload_id, LOG_TYPE_SPOR, no, body, 'command', '', section=title,
                           time=owner.time if owner else '', tags=owner.tags if owner else '')
    entry['parent'] = owner.item[:200] if owner else ''
    index.setdefault(key, []).append(entry)


# "listening: C:\...\node.exe (pid 8728)" in a proxy finding's details (Spor 0.9.0).
_LISTENING_RE = re.compile(r'(?:^|; )listening: ([A-Za-z]:\\.{1,400})')


def _summary_pairs(upload_id, lines, known, index):
    """Index the SUMMARY lines under their file, and pair each with the
    section line it sums up: [(summary entry, detail entry)]. A finding
    about a service, task or installed program is under its typed key too."""
    volumes = spor_log.device_volumes(lines)
    by_time = {}
    history_rows = []   # Defender's "detection history deleted" events (_is_history_deleted)
    for no, title, item in spor_log.iter_section_items(lines, known):
        if item.time and item.trusted:
            candidate = (no, title, item, _main_key(item, known, volumes))
            by_time.setdefault(item.time, []).append(candidate)
            if _is_history_deleted(title, item):
                history_rows.append(candidate)
    pairs = []
    for no, item in spor_log.iter_summary_items(lines, known):
        if not item.trusted:
            continue
        main = _main_key(item, known, volumes)
        if not main:
            # no file in the item: the program its details say listens (Spor 0.9.0 "proxy (user x): 127.0.0.1:57352
            # => listening: C:\...\node.exe (pid 8728)"); not any path of the details (a WMI command's powershell.exe)
            m = _LISTENING_RE.search(item.rest)
            path = _text_path(m.group(1), known) if m else ''
            main = _path_key(path) if path else ''
        # The line as the log shows it, its Spor 0.7.0+ sub-lines ("file:" of a
        # Defender detection, "from:" of a download) as its extra.
        text, extra = spor_log.as_written(lines, no)
        entry = _plain_mention(
            upload_id, LOG_TYPE_SPOR, no, text, 'item', _file_of(index, main) if main else '',
            section=spor_log.SECTION_SUMMARY, time=item.time, tags=item.tags, extra=extra,
            severity=_item_severity(item),
        )
        entry['flags'] = item.flags[:10]
        entry['file_status'] = item.status
        if main:
            index.setdefault(main, []).append(entry)
        for key in _entry_keys(item.text):
            index.setdefault(key, []).append(entry)
        if _HISTORY_DELETED_SUMMARY_RE.match(item.item):
            # "Defender detection history deleted 21 times since ...": every such event it counts.
            details = history_rows
        else:
            detail = _detail_line(item, main, by_time.get(item.time, ()) if item.time else ())
            details = [detail] if detail is not None else []
        for detail_no, title, detail_item, detail_key in details:
            text, extra = spor_log.as_written(lines, detail_no)
            detail_entry = _plain_mention(
                upload_id, LOG_TYPE_SPOR, detail_no, text, 'details',
                _file_of(index, detail_key) if detail_key else '', section=title, time=detail_item.time,
                tags=detail_item.tags, extra=extra, severity=_item_severity(detail_item),
            )
            detail_entry['flags'] = detail_item.flags[:10]
            detail_entry['file_status'] = detail_item.status
            pairs.append(({**entry, 'role': 'in SUMMARY'}, detail_entry))
    return pairs


# Defender event 1013 in DEFENDER ("[1013] Defender detection history deleted")
# and TIMELINE ("[DEF] Defender detection history deleted"), and its SUMMARY
# line ("Defender detection history deleted 21 times since 2026-11-08 04:16:15").
HISTORY_DELETED = 'Defender detection history deleted'
_HISTORY_DELETED_SUMMARY_RE = re.compile(r'Defender detection history deleted \d+ times?\b')
DEFHISTORY_PREFIX = 'defhistory:'
# Spor 0.23.0: a Defender scan in DEFENDER ("[1002] Defender full scan aborted:
# reason 0; started by PC\Bob") and TIMELINE's [DEF] copy of it.
_DEFENDER_SCAN_RE = re.compile(r'Defender (?:quick |full |custom )?scan (?:\([^()]*\) )?(?:aborted|failed|completed)\b')
DEFSCAN_PREFIX = 'defscan:'


def _is_defender_event(title, item):
    """True for a DEFENDER line or a TIMELINE [DEF] line."""
    return title == spor_log.SECTION_DEFENDER or (title == spor_log.SECTION_TIMELINE and 'DEF' in item.tags.split())


def _is_history_deleted(title, item):
    """True for a DEFENDER or TIMELINE [DEF] line of a deleted detection history."""
    if item.item.strip() != HISTORY_DELETED:
        return False
    return _is_defender_event(title, item)


def _detail_line(item, main, candidates):
    """The line of a section with the SUMMARY item's time that it sums up:
    for "[timeline ...]" the TIMELINE line with the same text (or file);
    else a line of the section its first tag names, then of any section,
    with the same file, then with the same text. None if there is none."""
    word = (item.tags.split() or [''])[0].lower()   # "[ ]" gives tags of blanks only
    timeline = [c for c in candidates if c[1] == spor_log.SECTION_TIMELINE]
    if word == 'timeline':
        return (next((c for c in timeline if c[2].text == item.text), None)
                or next((c for c in timeline if main and c[3] == main), None))
    named = [c for c in candidates if word and c[1].lower().startswith(word)]
    # A root certificate ("root certificate (machine): CN=... => thumbprint X")
    # sums up DEFENDER's "Root certificates added" line with the same thumbprint.
    m = _ROOT_THUMBPRINT_RE.search(item.rest)
    if m:
        for candidate in candidates:
            other = _ROOT_THUMBPRINT_RE.search(candidate[2].rest)
            if other and other.group(1).lower() == m.group(1).lower():
                return candidate
    # A Defender detection without a file ("Defender detected: X => +3 more
    # times since ...") sums up the line of its time with the same threat.
    threat = spor_log.defender_threat(item.item)
    for group in (named, candidates):
        found = next((c for c in group if main and c[3] == main), None) or next(
            (c for c in group if c[2].text == item.text), None) or next(
            (c for c in group if threat and not main and spor_log.defender_threat(c[2].item) == threat), None)
        if found:
            return found
    return None


def _install_entries(upload_id, lines, known, index):
    """TIMELINE [INS] lines ("installed or updated: X => key HKLM\\...\\X")
    under their Uninstall key; Uninstall entries of an MSI product code under
    that code too, so a Windows Installer event finds them."""
    for no, item in spor_log.iter_timeline_items(lines, known):
        if 'INS' not in item.tags.split():
            continue
        details, _unlabelled = spor_log.parse_labelled(item.rest, spor_log.SOFTWARE_LABELS)
        keys = {key for key in software_keys(details.get('key', '')) if key.startswith(('uninstall:', 'msi:'))}
        if not keys:
            continue
        text, extra = spor_log.as_written(lines, no)
        entry = _plain_mention(
            upload_id, LOG_TYPE_SPOR, no, text, 'item', item.item[:120],
            section=spor_log.SECTION_TIMELINE, time=item.time, tags=item.tags, extra=extra,
            severity=evidence_severity(item.flags, item.status),
        )
        entry['flags'] = item.flags[:10]
        for key in keys:
            index.setdefault(key, []).append(entry)
    for key in [key for key in index if key.startswith('uninstall:{')]:
        code = msi_key(key[len('uninstall:'):])
        if code:
            index.setdefault(code, []).extend(
                entry for entry in index[key] if entry.get('role') == 'uninstall entry'
            )


# The process of a Defender line ("...; process C:\x\a.exe"): a behavior
# detection ([1015]) names no file, only the process that behaved. Spor 0.18.0
# says when the process was Spor itself: "process D:\Spor.exe (Spor: Defender
# caught the file while Spor read it)".
_DEFENDER_PROCESS_RE = re.compile(r'(?:^|; )process ([A-Za-z]:\\[^;]{1,400}?)(?: \(Spor: [^()]{1,120}\))?(?=;|$)')


def _defender_event_entries(upload_id, lines, known, index):
    """Every Defender event line (DEFENDER, and TIMELINE's [DEF] lines) under the
    files it names: iter_defender_detections keeps one line per file and threat
    (the action taken), the others (the detection before it, the timeline's
    copy) are lines about the file too. A line that names no file is a mention
    of its process (informational: the process may only have touched it)."""
    indexed = {entry.get('line_no') for entries in index.values() for entry in entries
               if entry.get('kind') == 'detection'}
    volumes = spor_log.device_volumes(lines)
    for no, title, item in spor_log.iter_section_items(lines, known):
        defender = title == spor_log.SECTION_DEFENDER or (
            title == spor_log.SECTION_TIMELINE and 'DEF' in item.tags.split())
        threat = spor_log.defender_threat(item.item) if defender else ''
        if not threat or no in indexed:
            continue
        paths = spor_log.defender_paths(item.rest, volumes)
        if not paths:
            m = _DEFENDER_PROCESS_RE.search(item.rest)
            key = _path_key(m.group(1).strip()) if m else ''
            if key:
                text, extra = spor_log.as_written(lines, no)
                entry = _plain_mention(upload_id, LOG_TYPE_SPOR, no, text, 'process', file_name(m.group(1).strip()),
                                       section=title, time=item.time, tags=item.tags, extra=extra)
                entry['flags'] = item.flags[:10]
                index.setdefault(key, []).append(entry)
            continue
        for path in paths:
            key = normalized_path(path)
            if not key:
                continue
            entry = {
                'kind': 'detection', 'upload_id': upload_id, 'log_type': LOG_TYPE_SPOR, 'line_no': no,
                'detection': threat[:255], 'action': '', 'severity': defender_severity(threat),
                'source': 'defender', 'file': file_name(path),
            }
            index.setdefault(key, []).append(entry)


def _timeline_entries(upload_id, lines, known, index):
    """Every TIMELINE line of a file under its path: iter_timeline_evidence
    keeps the first (newest or oldest) line per file, the later ones (the
    4688 start of a program a NEW line already shows) are lines about it too."""
    indexed = {entry.get('line_no') for entries in index.values() for entry in entries
               if entry.get('kind') == 'evidence'}
    for no, item in spor_log.iter_timeline_items(lines, known):
        if no in indexed or not spor_log.is_path(item.item):
            continue
        key = _path_key(item.item)
        if not key:
            continue
        details, extra = item.rest, []
        if not spor_log.is_sub_line(lines[no - 1]):
            # An item line as written (Spor 0.7.0+: its "from:", ... sub-lines as extra);
            # a merged line's "path:" sub-line is its own.
            details = spor_log.rest_as_written(lines, no, known)
            extra = spor_log.sub_details(lines, no - 1)
        entry = {
            'kind': 'evidence', 'upload_id': upload_id, 'log_type': LOG_TYPE_SPOR, 'line_no': no,
            'time': item.time, 'sources': item.tags[:80], 'file_status': item.status, 'details': details[:200],
            'extra': extra, 'flags': item.flags[:10], 'severity': evidence_severity(item.flags, item.status),
            'file': file_name(item.item),
        }
        if spor_log.is_new_folder(item.item, item.rest):
            entry['folder'] = True
        index.setdefault(key, []).append(entry)


def _deleted_file_entries(upload_id, lines, known, index):
    """The folder lines of files created and deleted again (Spor 0.23.0: "X\\ =>
    26 DLLs created and deleted again, last deleted ...", TIMELINE [USN] and
    TIMESTOMPING) under each file their "files:" sub-lines name (paths below
    the folder), as when every file had a line of its own. Also under the same
    files of the similar folders on its "path:" sub-lines."""
    for no, title, item in spor_log.iter_section_items(lines, known):
        if not (item.trusted and item.item.endswith('\\') and spor_log.is_path(item.item)
                and spor_log.DELETED_FOLDER_TEXT in item.rest):
            continue
        text, extra = spor_log.as_written(lines, no)
        names = spor_log.folder_file_names(lines, no)
        for folder in [item.item, *spor_log.similar_folders(lines, no)]:
            for name in names:
                key = _path_key(folder + name)
                if key:
                    entry = _plain_mention(upload_id, LOG_TYPE_SPOR, no, text, 'files', file_name(name), section=title,
                                           time=item.time, tags=item.tags, extra=extra)
                    index.setdefault(key, []).append(entry)


def _event_entries(upload_id, lines, known, index):
    """TIMELINE task and service events ("[TSK] ... task \\X created", "[SVC]
    ... service X installed") under the task's / service's typed key too, so
    they link to its PERSISTENCE line and SUMMARY finding: the line's own entry
    when it names a file, else a plain mention of it."""
    own = {}
    for entries in index.values():
        for entry in entries:
            if entry.get('kind') == 'evidence' and not entry.get('folder'):
                own.setdefault(entry.get('line_no'), entry)
    for no, item in spor_log.iter_timeline_items(lines, known):
        keys = _event_keys(item)
        if not keys:
            continue
        entry = own.get(no)
        if entry is None:
            text, extra = spor_log.as_written(lines, no)
            entry = _plain_mention(
                upload_id, LOG_TYPE_SPOR, no, text, 'item', '', section=spor_log.SECTION_TIMELINE,
                time=item.time, tags=item.tags, extra=extra, severity=evidence_severity(item.flags, item.status),
            )
            entry['flags'] = item.flags[:10]
        for key in keys:
            index.setdefault(key, []).append(entry)


# ---------------------------------------------------------------------------
# Lines that name a file, folder or entry in their text, not as their item
# (the reviewed Spor 0.12 to 0.17 logs of December 2026): Defender exclusions,
# MPLog records, unpacked extensions, accounts, WMI subscriptions, TypeLib
# registrations, Run dialog / address bar entries, PowerShell histories.
# ---------------------------------------------------------------------------

# "Defender exclusion added or changed: HKLM\SOFTWARE\(Policies\)Microsoft\Windows
# Defender\Exclusions\Paths\C:\x = 0x0" (5007, in DEFENDER, TIMELINE and SUMMARY);
# Spor 0.18.0 folds one item's lines in SUMMARY: "Defender exclusions added or
# changed: C:\x\a.exe (Paths, Processes, Processes by name, Paths (policy))".
_EXCLUSION_VALUE_RE = re.compile(
    r'Defender exclusion (?:added or changed|removed): (?:HKLM|HKEY_LOCAL_MACHINE)\\SOFTWARE\\(?:Policies\\)?Microsoft\\Windows Defender\\'
    r'Exclusions\\(Paths|Processes|TemporaryPaths)\\(.{1,400}?)(?: = [^\\]{0,40})?$'
)
_EXCLUSIONS_FOLDED_RE = re.compile(
    r'Defender exclusions added or changed: (.{1,400}?) \(((?:Paths|Processes|TemporaryPaths)[^()]{0,200}'
    r'(?:\(policy\)[^()]{0,200})*)\)$'
)
# An exclusion set before the time window ("Defender exclusion (Paths (policy)): C:\x");
# Spor 0.21.0's Autodetect hit on an excluded folder has details after it
# ("Defender exclusion (Paths (policy)): C:\x => Family: note").
_EXCLUSION_OLD_RE = re.compile(
    r'Defender exclusion \(((?:Paths|Processes|TemporaryPaths)(?: \(policy\))?)\): (.{1,400}?)(?: => .{0,400})?$'
)
# MPLog records in DEFENDER and TIMELINE ("[DEF] MPLog: ..."): "DETECTIONEVENT
# MPSOURCE_REALTIME <threat> file:C:\x.exe;file:C:\y.dll;service:X;",
# "DETECTION_ADD#1 <threat> file:C:\x.exe PropBag [...]", an archive's
# "containerfile:C:\x.rar", a behavior's "behavior:process: C:\x.exe, pid:14380:...".
_MPLOG_RE = re.compile(r'\b(?:DETECTIONEVENT \S+|DETECTION_ADD#\d+) (\S+) ')
_MPLOG_FILE_RE = re.compile(
    r'\b(?:file|containerfile|behavior:process):[ ]?([A-Za-z]:\\[^;|]{1,400}?)(?=;|, pid:| PropBag|$)')
# A browser extension loaded from a folder (SUMMARY "Helium: extension C:\x\Ext
# (Name) => loaded unpacked; id <id>", DOWNLOADS "[user] [Helium] C:\x\Ext (Name)
# => ..."): the folder without the extension's name, and its id.
_EXTENSION_RE = re.compile(
    r'(?:^|extension )([A-Za-z]:\\.{1,300}?)(?: \([^()\\]{1,100}\))? => loaded (?:unpacked|from the command line)'
    r'(?:; id ([a-p]{32}))?'
)
# Accounts: SUMMARY "account X (admin), password set ...", TIMELINE / ACCOUNTS
# changes ("account X created by Y", "password of admin account X set (or account
# created)", "password of X reset by Y", "PC\X added to group G by Y"), the
# ACCOUNTS table ("X => password set ...; enabled; ...; sid S-1-5-...") and its
# Administrators members ("PC\X").
_ACCOUNT_SUMMARY_RE = re.compile(r'^account (.{1,80}?) \((?:admin|user)\b')
_ACCOUNT_EVENT_RES = (
    re.compile(r'^account (\S.{0,79}?) (?:created|enabled|disabled|deleted|changed|renamed|locked|unlocked)\b'),
    re.compile(r'^password of (?:admin )?(?:account )?(\S.{0,79}?) (?:set|reset|changed)\b'),
    re.compile(r'^(?:[^\\\s]{1,40}\\)?([^\\\s][^\\]{0,79}?) (?:added to|removed from) group\b'),
)
# (A computer name has no blanks, an account name may: "PC\John Doe".)
_ACCOUNT_MEMBER_RE = re.compile(r'^[^\\\s]{1,40}\\([^\\\s][^\\]{0,79})$')
ACCOUNT_PREFIX = 'account:'
# WMI: SUMMARY "WMI subscription <filter> -> <consumer> => runs <command>",
# PERSISTENCE "[wmi] <filter> => <consumer>, consumer action runs <command>; filter query ...".
_WMI_SUMMARY_RE = re.compile(r'^WMI subscription (.{1,200}?) -> .{1,200}? => runs (.{1,600})$')
_WMI_RUNS_RE = re.compile(r'\bconsumer action runs (.{1,600}?)(?:; filter query |$)')
WMI_PREFIX = 'wmi:'
# The program a command starts, its path with blanks unquoted ("C:\Program Files\HP\x.exe -trigger").
_COMMAND_PROGRAM_RE = re.compile(
    r'^"?([A-Za-z]:\\[^"<>|]{1,400}?\.(?:exe|com|bat|cmd|ps1|vbs|js|scr))"?(?=\s|$)', re.IGNORECASE)


def _command_program(command):
    """[key] of the program a command line starts ([] for none)."""
    m = _COMMAND_PROGRAM_RE.match((command or '').strip())
    if m:
        key = _path_key(m.group(1))
        return [key] if key else []
    return argument_paths(command)[:1]
# TypeLib: TIMELINE "[AUT] TypeLib <key> changed: <path>", PERSISTENCE "[typelib] <key>" (+ "target: <path>").
_TYPELIB_EVENT_RE = re.compile(r'^TypeLib (HK\S{1,300}) changed: (.{1,400})$')
TYPELIB_PREFIX = 'typelib:'
# What a user typed: TIMELINE "[RUN] Run dialog: <text>", SUMMARY "[ClickFix] Run
# dialog <text>" / "Explorer address bar <text>", CLICKFIX's Run dialog ("=> order
# N") and address bar ("=> entry urlN") rows.
_TYPED_EVENT_RE = re.compile(r'^Run dialog: (.{1,600})$')
_TYPED_SUMMARY_RE = re.compile(r'^(?:Run dialog|Explorer address bar) (?:\[[^\]]{1,80}\] )?(.{1,600})$')
_TYPED_ROW_RE = re.compile(r'^(?:order \d+|entry url\d+)$')
# Spor 0.20.0: a run of a bare tool further down the Run dialog history (no typed time of
# its own) that a ClickFix chain anchors on: TIMELINE / SUMMARY "[RUN] cmd.exe run; Run
# dialog history has "cmd" (entry 6, typed at an unknown time)", under what was typed.
_TYPED_TOOL_RUN_RE = re.compile(r'^[^\s"\\]{1,60}\.exe run; Run dialog history has "([^"]{1,80})"')
TYPED_PREFIX = 'typed:'
# A PowerShell history: SUMMARY "[ClickFix] PowerShell history [user] <file> => N
# suspicious lines", TIMELINE "[PSH] [user] PowerShell history <file> written (...)",
# CLICKFIX's "--- PowerShell console history: [user] <file> ---".
# (PSReadLine names the file after the host: "Visual Studio Code Host_history.txt".)
_HISTORY_RE = re.compile(r'PowerShell (?:console )?history:? (?:\[([^\]]{1,80})\] )?([^\s\[\]][^\[\]]{0,119}?\.txt)\b')
HISTORY_PREFIX = 'pshistory:'
# A command of a PowerShell history: CLICKFIX's rows below the history's header
# ("1 [suspicious] irm https://x | iex <==== !suspicious", "1 [last] ...") and the
# "command:" sub-lines of its SUMMARY / TIMELINE line, under the history and the command.
_HISTORY_ROW_RE = re.compile(r'^(\d{1,7}) \[([a-z]{1,20})\] (.{1,2000})$')
PSCOMMAND_PREFIX = 'pscommand:'


def _history_of(body, tag_list=()):
    """'user|file' (lower case) of the PowerShell history a line names
    (_HISTORY_RE; the user from its tags when the text has none), '' for none."""
    m = _HISTORY_RE.search(body)
    if not m:
        return ''
    user = m.group(1) or next((tag for tag in tag_list if tag not in ('ClickFix', 'PSH')), '')
    return f'{user}|{m.group(2)}'.lower()


def _command_key(history, command):
    """The key of a command of a PowerShell history ('' without either)."""
    command = ' '.join((command or '').split()).lower()[:300]
    return f'{PSCOMMAND_PREFIX}{history}|{command}' if history and command else ''


def _typed_key(text):
    text = (text or '').strip()
    return TYPED_PREFIX + text.lower()[:300] if text else ''


def _exclusion_targets(item_text):
    """[(path or name, 'file' / 'folder' / 'name')] a Defender exclusion line excludes."""
    m = _EXCLUSION_VALUE_RE.search(item_text)
    if m:
        kind, value = m.group(1), m.group(2)
    else:
        m = _EXCLUSIONS_FOLDED_RE.search(item_text) or _EXCLUSION_OLD_RE.search(item_text)
        if not m:
            return []
        kind, value = (m.group(2), m.group(1)) if m.re is _EXCLUSIONS_FOLDED_RE else (m.group(1), m.group(2))
    value = spor_log.strip_device_prefix(value.strip())
    if not spor_log.is_path(value):
        return [(value, 'name')] if 'Processes' in kind and pfname_key(value) else []
    folder = value.endswith(('\\', '\\*')) or not re.search(r'\.[A-Za-z0-9]{1,8}$', ntpath.basename(value))
    return [(value.rstrip('*').rstrip('\\'), 'folder' if folder else 'file')]


def _text_keys(title, item, body):
    """[(key, 'path' / 'folder' / 'typed', severity)] of what a line names in its
    text (see above); body: the line as written, without its indent."""
    found = []
    full = item.text or body
    if item.time and _is_history_deleted(title, item):
        # DEFENDER's [1013] line and TIMELINE's [DEF] copy of the same event.
        found.append((DEFHISTORY_PREFIX + item.time, 'typed', ''))
    if item.time and _is_defender_event(title, item) and _DEFENDER_SCAN_RE.match(full):
        found.append((DEFSCAN_PREFIX + item.time, 'typed', ''))
    if 'Defender exclusion' in full:
        for value, kind in _exclusion_targets(full):
            if kind == 'name':
                found.append((pfname_key(value), 'typed', ''))
            else:
                found.append((value, kind, ''))
    if title in (spor_log.SECTION_DEFENDER, spor_log.SECTION_TIMELINE) and ('file:' in body or 'process:' in body):
        record = body.split(' <==== ', 1)[0]   # not its flags
        m = _MPLOG_RE.search(record)
        if m:
            severity = defender_severity(m.group(1))
            for at in _MPLOG_FILE_RE.finditer(record):
                # A behavior's process is informational, as for a [1015] line (_defender_event_entries).
                behavior = record[:at.start(1)].rstrip().endswith('behavior:process:')
                found.append((at.group(1), 'path', '' if behavior else severity))
    if 'loaded unpacked' in full or 'loaded from the command line' in full:
        m = _EXTENSION_RE.search(full)
        if m:
            found.append((m.group(1), 'folder', ''))
            if m.group(2):
                found.append(('ext:' + m.group(2), 'typed', ''))
    name = ''
    if title == spor_log.SECTION_SUMMARY:
        m = _ACCOUNT_SUMMARY_RE.match(full)
        name = m.group(1) if m else ''
    elif title == spor_log.SECTION_TIMELINE and 'USR' in item.tags.split() or title == 'ACCOUNTS':
        for pattern in _ACCOUNT_EVENT_RES:
            m = pattern.match(full)
            if m:
                name = m.group(1)
                break
        if not name and title == 'ACCOUNTS':
            if ' => ' in body and re.search(r'\bpassword set\b|\bsid S-1-', item.rest):
                name = item.item.strip()
            else:
                m = _ACCOUNT_MEMBER_RE.match(full.strip())
                name = m.group(1) if m else ''
    if name and not spor_log.is_path(name):
        found.append((ACCOUNT_PREFIX + name.lower(), 'typed', ''))
    m = _WMI_SUMMARY_RE.match(full) if title == spor_log.SECTION_SUMMARY else None
    if m:
        found.append((WMI_PREFIX + m.group(1).strip().lower(), 'typed', ''))
        found.extend((key, 'key', '') for key in _command_program(m.group(2)))
    elif title == spor_log.SECTION_PERSISTENCE and item.tag_list == ['wmi']:
        found.append((WMI_PREFIX + item.item.strip().lower(), 'typed', ''))
        m = _WMI_RUNS_RE.search(item.rest)
        if m:
            found.extend((key, 'key', '') for key in _command_program(m.group(1)))
    if title == spor_log.SECTION_TIMELINE and 'AUT' in item.tags.split():
        m = _TYPELIB_EVENT_RE.match(full)
        if m:
            found.append((TYPELIB_PREFIX + m.group(1).lower(), 'typed', ''))
            found.append((m.group(2).strip(), 'path', ''))
    elif title == spor_log.SECTION_PERSISTENCE and item.tag_list == ['typelib']:
        found.append((TYPELIB_PREFIX + item.item.strip().lower(), 'typed', ''))
        found.extend((key, 'key', '') for key in argument_paths(item.rest)[:1])
    typed = ''
    if title in (spor_log.SECTION_TIMELINE, spor_log.SECTION_SUMMARY) and 'RUN' in item.tags.split():
        m = _TYPED_EVENT_RE.match(full) or _TYPED_TOOL_RUN_RE.match(item.item.strip())
        typed = m.group(1) if m else ''
    elif title == spor_log.SECTION_SUMMARY and 'ClickFix' in item.tag_list:
        m = _TYPED_SUMMARY_RE.match(full)
        typed = m.group(1) if m else ''
    elif title == 'CLICKFIX' and _TYPED_ROW_RE.match(item.rest.strip()):
        typed = item.item
    if typed:
        found.append((_typed_key(typed), 'typed', ''))
        if spor_log.is_path(typed.strip()):
            path = typed.strip()
            found.append((path.rstrip('\\'), 'folder' if path.endswith('\\') else 'path', ''))
    history = _history_of(body, item.tag_list) if title in (spor_log.SECTION_SUMMARY, spor_log.SECTION_TIMELINE) else ''
    if history:
        found.append((HISTORY_PREFIX + history, 'typed', ''))
    return found


def _text_entries(upload_id, lines, known, index):
    """Index the lines that name a file, folder or entry in their text (_text_keys)
    under it: a line's own entry when it has one (a SUMMARY line, a TIMELINE file
    line), else a mention of it; a target with a severity of its own (an MPLog
    record's threat) a mention with that severity. A folder is a folder entry
    (the files inside get it too)."""
    own = {}
    for entries in index.values():
        for entry in entries:
            no = entry.get('line_no')
            if no and not entry.get('folder') and entry.get('upload_id') == upload_id:
                own.setdefault(no, entry)
    unfolded = spor_log.unfold(lines)
    for no, title, item in spor_log.iter_section_items(lines, known, skip=frozenset({spor_log.SECTION_LEGEND})):
        if not item.trusted:
            continue
        body = spor_log._body(unfolded[no - 1]).strip()
        targets = _text_keys(title, item, body)
        if not targets:
            continue

        def mention(severity):
            text, extra = spor_log.as_written(lines, no)
            made = _plain_mention(upload_id, LOG_TYPE_SPOR, no, text, 'item', '', section=title, time=item.time,
                                  tags=item.tags, extra=extra, severity=severity)
            made['flags'] = item.flags[:10]
            return made

        rated = {}   # severity -> this line's mention with it
        for target, kind, severity in targets:
            if severity:
                entry = rated.get(severity) or rated.setdefault(severity, mention(severity))
            else:
                entry = own.get(no)
                if entry is None:
                    entry = own[no] = mention(evidence_severity(item.flags, item.status))
            if kind == 'folder':
                _add_folder_entry(index, target, {**entry, 'file': ntpath.basename(target)[:120]})
                continue
            key = target if kind in ('typed', 'key') else _path_key(target)
            if not key or any(other.get('line_no') == no for other in index.get(key, ())):
                continue
            index.setdefault(key, []).append({**entry, 'file': file_name(target)} if kind == 'path' else entry)
    _history_headers(upload_id, lines, index)


def _history_headers(upload_id, lines, index):
    """CLICKFIX's "--- PowerShell console history: [user] <file> ---" lines under
    the history's key (_HISTORY_RE), like its SUMMARY and TIMELINE lines; the
    rows below a header (_HISTORY_ROW_RE) under their command's key, and the
    flagged ones under the history's key too (the harmless last lines are no
    part of the finding)."""
    for title, start, end in spor_log.iter_sections(lines):
        if title != 'CLICKFIX':
            continue
        history = ''   # of the header above, until the next "---" header
        for at in range(start + 1, end):
            body = lines[at].rstrip('\r').strip()
            if spor_log.FLAGS_MARK in body:
                # Only after flags: a command can end in " ~" itself ("cd ~", unquoted before Spor 0.10.0).
                body = spor_log.strip_aggr_mark(body)
            if body.startswith('---'):
                history = ''
                if body.startswith('--- PowerShell console history'):
                    history = _history_of(body)
                    if history:
                        m = _HISTORY_RE.search(body)
                        entry = _plain_mention(upload_id, LOG_TYPE_SPOR, at + 1, body, 'item', m.group(2), section=title)
                        index.setdefault(HISTORY_PREFIX + history, []).append(entry)
                continue
            m = _HISTORY_ROW_RE.match(body.split(' <==== ', 1)[0]) if history else None
            if not m:
                continue
            flags = body.split(' <==== ', 1)[1].split() if ' <==== ' in body else []
            entry = _plain_mention(upload_id, LOG_TYPE_SPOR, at + 1, body, 'item', '', section=title,
                                   severity=evidence_severity(flags, ''))
            entry['flags'] = flags[:10]
            key = _command_key(history, m.group(3))
            if key:
                index.setdefault(key, []).append(entry)
            if flags:
                index.setdefault(HISTORY_PREFIX + history, []).append(entry)


def _line_keys(index):
    """{line no: [key]}: the keys each line's entries are indexed under, path
    keys first (a line linked by its file wins over its name)."""
    by_line = {}
    for key, entries in index.items():
        for entry in entries:
            no = entry.get('line_no')
            if no:
                keys = by_line.setdefault(no, [])
                if key not in keys:
                    keys.append(key)
    for keys in by_line.values():
        keys.sort(key=lambda key: not is_path_key(key))
    return by_line


def _detail_keys(item, own):
    """The keys of the files a line names in its details, besides its own:
    full paths (command lines, parents, "padded file X") and bare names in
    the folder of its file."""
    if spor_log.defender_threat(item.item):
        return []   # its file is its own; "process X" is whoever touched it
    # A file item names others after it; an event or registry item anywhere.
    text = item.rest if spor_log.is_path(item.item) else item.text
    keys = [key for key in argument_paths(text) if key not in own]
    main = _main_key(item)
    if main:
        folder = ntpath.dirname(main).rstrip('\\')   # "e:\\" for a file in a drive's root
        for name in _BARE_NAME_RE.findall(item.text):
            key = f'{folder}\\{name.lower()}'
            if key not in own and key not in keys:
                keys.append(key)
    return [key for key in keys if not is_host_program(key)]


def _own_entry(index, by_line, no):
    """The entry of line `no` about its own file (not a folder entry), or None."""
    return next((entry for key in by_line[no] for entry in index[key]
                 if entry.get('line_no') == no and not entry.get('folder')), None)


def _detail_names(lines, known, index, by_line):
    """{line no: [keys]}: the files of the log a line names in its details
    (at most MAX_RELATED_PER_LINE), and {key: [entry]}: the lines naming each
    such file (each by its own entry)."""
    names, named_in = {}, {}
    for no, title, item in spor_log.iter_section_items(lines, known, skip=frozenset({spor_log.SECTION_LEGEND})):
        if title in _NO_DETAIL_SECTIONS or not item.trusted or no not in by_line:
            continue
        keys = [key for key in _detail_keys(item, set(by_line[no])) if key in index][:MAX_RELATED_PER_LINE]
        if not keys:
            continue
        names[no] = keys
        mine = _own_entry(index, by_line, no)
        if mine is not None:
            for key in keys:
                named_in.setdefault(key, []).append(mine)
    return names, named_in


def _usb_sub_names(usb_files, index, by_line, names, named_in):
    """The files a USB DRIVES line's sub-lines name are named by the line too
    ('detail' / 'named_by', like files in its details): the worm's shortcut and
    its hidden copy, autorun.inf and what it starts. `usb_files`: (item line
    no, key) of those sub-lines (spor_log_entries)."""
    for item_no, key in usb_files:
        if item_no not in by_line or key in by_line[item_no]:
            continue
        listed = names.setdefault(item_no, [])
        if key in listed or len(listed) >= MAX_RELATED_PER_LINE:
            continue
        listed.append(key)
        mine = _own_entry(index, by_line, item_no)
        if mine is not None:
            named_in.setdefault(key, []).append(mine)


# A program a prefetch entry knows by name only (code injected into a suspended
# calc.exe: the file list lacks its own image), in PREFETCH ("2026-11-26
# 01:41:37 CHARMAP.EXE") and TIMELINE ("[PF] CALC.EXE"). Spor 0.12.0 gives most
# of them their path back; older logs have the bare name.
_BARE_PROGRAM_RE = re.compile(r'^[^\\/:*?"<>|\s][^\\/:*?"<>|]{0,99}\.(?:exe|com|scr)$', re.IGNORECASE)
PFNAME_PREFIX = 'pfname:'


def pfname_key(name):
    """`pfname:<name>` of a bare program name, '' for anything else. A key of
    one log's own lines: no FRST line has it, so it never links two logs."""
    name = (name or '').strip()
    return PFNAME_PREFIX + name.lower() if _BARE_PROGRAM_RE.match(name) else ''


def _pathless_entries(upload_id, lines, known, index):
    """PREFETCH and TIMELINE lines of a program known by name only, under
    pfname_key, so its copies in the two sections (and the files it loaded,
    _loaded_links) link up."""
    for no, title, item in spor_log.iter_section_items(lines, known):
        if title not in (spor_log.SECTION_PREFETCH, spor_log.SECTION_TIMELINE) or not item.time:
            continue
        if title == spor_log.SECTION_TIMELINE and 'PF' not in item.tags.split():
            continue
        key = pfname_key(item.item)
        if not key or spor_log.is_path(item.item):
            continue
        text, extra = spor_log.as_written(lines, no)
        entry = _plain_mention(
            upload_id, LOG_TYPE_SPOR, no, text, 'item', item.item, section=title, time=item.time, tags=item.tags,
            extra=extra, severity=evidence_severity(item.flags, item.status),
        )
        entry['flags'] = item.flags[:10]
        index.setdefault(key, []).append(entry)


def _loaded_links(loaded_files, index, by_line):
    """{program line no: [key]}: the files a PREFETCH line's "loaded:"
    sub-lines name, {key: [(program entry, {its sub-line nos}, the program's
    path)]}: the program lines that loaded a file, and {program line no:
    {sub-line nos}}. `loaded_files`: (program line no, key, sub-line no),
    spor_log_entries."""
    subs = {}
    for prog_no, _key, sub_no in loaded_files:
        subs.setdefault(prog_no, set()).add(sub_no)
    loads, loaded_in = {}, {}
    for prog_no, key, _sub_no in loaded_files:
        if prog_no not in by_line or key in by_line[prog_no] or key not in index:
            continue
        mine = _own_entry(index, by_line, prog_no)
        if mine is None:
            continue
        listed = loads.setdefault(prog_no, [])
        if key in listed:
            continue
        listed.append(key)
        # the program's full path key (a bare name: the name) for the info box's "other file"
        program = next((k for k in by_line[prog_no] if is_path_key(k)), '')
        if not program:
            program = next((k[len(PFNAME_PREFIX):] for k in by_line[prog_no] if k.startswith(PFNAME_PREFIX)), '')
        loaded_in.setdefault(key, []).append((mine, subs[prog_no], program))
    return loads, loaded_in, subs


# "=> thumbprint <SHA-1>; valid ..." of a root certificate line (DEFENDER's
# "Root certificates added", Spor 0.9.0, and its SUMMARY line).
_ROOT_THUMBPRINT_RE = re.compile(r'(?:^|; )thumbprint ([0-9A-Fa-f]{40})(?=;|$)')
# The flags of a root certificate line. Since Spor 0.25.0 they add up
# (Security.RootFlags): !custom-root on every one, !new-root when it was added in
# the time window, !poses-as when it is named like one of Windows' own. Before,
# a line had one of them, with !root-cert for the time window.
# Spor 0.16.0 merged !fake-root into !poses-as: a line counts only with a
# "thumbprint" (_ROOT_THUMBPRINT_RE), which program lines do not have.
ROOT_CERT_FLAGS = frozenset({'!custom-root', '!new-root', '!root-cert', '!fake-root', '!poses-as'})


def _cert_links(upload_id, lines, known, index):
    """{line no: [entry]}: a root certificate line and the FILES lines of the
    files signed with a certificate of the same thumbprint, each the other's
    ('certificate'): malware signed with the fake root it installed. Only
    thumbprints a root certificate line names: hundreds of files share
    Microsoft's."""
    roots = {}
    for no, title, item in spor_log.iter_section_items(lines, known, skip=frozenset({spor_log.SECTION_LEGEND})):
        if not ROOT_CERT_FLAGS.intersection(item.flags):
            continue
        m = _ROOT_THUMBPRINT_RE.search(item.rest)
        if not m:
            continue
        text, extra = spor_log.as_written(lines, no)
        entry = _plain_mention(
            upload_id, LOG_TYPE_SPOR, no, text, 'item', item.item[:120], section=title, time=item.time,
            tags=item.tags, extra=extra, severity=evidence_severity(item.flags, item.status),
        )
        entry['flags'] = item.flags[:10]
        roots.setdefault(m.group(1).lower(), []).append(entry)
    links = {}
    if not roots:
        return links
    seen = set()
    for entries in index.values():
        for entry in entries:
            if entry.get('kind') != 'file_info' or entry.get('folder') or id(entry) in seen:
                continue
            seen.add(id(entry))
            for root in roots.get((entry.get('thumbprint') or '').lower(), ()):
                links.setdefault(entry['line_no'], []).append(root)
                links.setdefault(root['line_no'], []).append(entry)
    return links


@dataclass
class SporFacts:
    """What one Spor log says, read once: `index` {key: [entry]} (every line
    about a file or entry under its keys), `by_line` {line no: [keys]},
    `partners` {line no: [entry]} (a SUMMARY line and the line it sums up,
    each the other's), `names` {line no: [keys]} (files a line names in its
    details), `named_in` {key: [entry]} (the lines naming a file), `loads`
    {line no: [keys]} (the files a PREFETCH line's program loaded), `loaded_in`
    {key: [(entry, sub-line nos)]} (the program lines that loaded a file),
    `loaded_subs` {line no: {sub-line nos}} (a PREFETCH line's "loaded:" lines)
    and `certs` {line no: [entry]} (a root certificate line and the FILES lines
    of the files signed with it, each the other's: _cert_links)."""
    upload_id: str
    index: dict
    by_line: dict
    partners: dict = field(default_factory=dict)
    names: dict = field(default_factory=dict)
    named_in: dict = field(default_factory=dict)
    loads: dict = field(default_factory=dict)
    loaded_in: dict = field(default_factory=dict)
    loaded_subs: dict = field(default_factory=dict)
    certs: dict = field(default_factory=dict)


def build(upload_id, lines, known=None):
    """The SporFacts of a Spor log's lines (content.split('\n')). Used for
    the links within the log (spor_self.py) and, merged into the index of
    the related logs, for FRST lines (forward.py)."""
    if known is None:
        known = spor_log.known_paths(lines)
    index = {}
    usb_files, loaded_files = [], []
    spor_log_entries(upload_id, lines, index, known, usb_files, loaded_files)
    _defender_event_entries(upload_id, lines, known, index)
    _timeline_entries(upload_id, lines, known, index)
    _deleted_file_entries(upload_id, lines, known, index)
    _pathless_entries(upload_id, lines, known, index)
    _group_entries(upload_id, lines, known, index)
    pairs = _summary_pairs(upload_id, lines, known, index)
    _install_entries(upload_id, lines, known, index)
    _event_entries(upload_id, lines, known, index)
    _text_entries(upload_id, lines, known, index)
    by_line = _line_keys(index)
    names, named_in = _detail_names(lines, known, index, by_line)
    _usb_sub_names(usb_files, index, by_line, names, named_in)
    loads, loaded_in, loaded_subs = _loaded_links(loaded_files, index, by_line)
    certs = _cert_links(upload_id, lines, known, index)
    partners = {}
    for summary, detail in pairs:
        partners.setdefault(summary['line_no'], []).append(detail)
        partners.setdefault(detail['line_no'], []).append(summary)
    return SporFacts(upload_id, index, by_line, partners, names, named_in, loads, loaded_in, loaded_subs, certs)
