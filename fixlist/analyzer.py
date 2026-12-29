import logging
import re
import time
from datetime import datetime
from typing import Iterable, NamedTuple

from django.db import transaction
from django.db.models import F

from . import frst_extractors as ex
from . import alert_text, log_layout, regex_bench, regex_engine, script_matcher
from . import spor_extractors
from .spor_log import strip_aggr_mark
from .regex_engine import _re2  # noqa: F401 - re-exported: tests check whether re2 is installed
from .machine_signals import SYSTEM_PROFILE_NAMES
from .log_types import ANALYZED_LOG_TYPES, LOG_TYPE_SPOR, default_rule_scope, rule_scope_log_type
from .fact_index import FactIndex
from .models import (
    ClassificationRule, FactRule, FactTagSource, ParsedFilepathExclusion, RuleCondition, SiteConfig,
    get_default_rule_owner_id, detect_log_type,
)
from .rule_sets import SHARED_RULE_SET_KEY, parse_rule_set_key, shared_rule_owners_q, split_viewer_key
from .status_types import (
    STATUS_PRECEDENCE,
    VALID_STATUSES,
    STATUS_LABELS,
    STATUS_CSS_CLASS,
    dominant_status,
    precedence_rank,
)

FRST_END_OF_ADDITION = "==================== End of Addition.txt ======================="
FRST_END_OF_LOG = "==================== End of FRST.txt ========================"
# End markers are localized (e.g. "Ende von FRST.txt", "Fin de FRST.txt", "结束 在 FRST.txt"),
# but always wrap the literal file name in '=' delimiters. Match on that structure.
FRST_END_OF_LOG_RE = re.compile(r'={3,}[^\n]*?FRST\.txt[^\n]*?={3,}')
FRST_END_OF_ADDITION_RE = re.compile(r'={3,}[^\n]*?Addition\.txt[^\n]*?={3,}')
FRST_CONTEXT_MARKERS = (
    "Farbar Recovery Scan Tool",
    "Addition.txt",
    "FRST.txt",
    "Loaded Profiles:",
)

# The extractors a line is parsed with: the one list in frst_extractors, so the
# analyzer and get_frst_entry() can never cover different entry types.
PARSER_ORDER = ex._ALL_EXTRACTORS


def _ordered_status_codes(statuses: Iterable[str]) -> str:
    available = {s for s in statuses if s in VALID_STATUSES and s != "?"}
    if not available:
        return "?"
    return "".join(s for s in STATUS_PRECEDENCE if s in available)


_dominant_status = dominant_status


def _when_text(moment: datetime, days_ago: int) -> str:
    """'today at 10:00:00', 'yesterday at ...' or 'N days ago on <date time>' for a warning."""
    if days_ago == 0:
        return f"today at {moment.strftime('%H:%M:%S')}"
    if days_ago == 1:
        return f"yesterday at {moment.strftime('%H:%M:%S')}"
    return f"{days_ago} days ago on {moment.strftime('%Y-%m-%d %H:%M:%S')}"


def _dedupe(items: Iterable[str]) -> list[str]:
    seen = set()
    deduped = []
    for item in items:
        if item and item not in seen:
            deduped.append(item)
            seen.add(item)
    return deduped


def _line_core_and_description(raw_line: str) -> tuple[str, str]:
    core = ex.strip_description(raw_line)
    description = ex.get_description(raw_line)
    return core, description


def _build_warning(code: str, title: str, message: str, details: Iterable[str] | None = None) -> dict:
    detail_list = [detail for detail in (details or []) if detail]
    return {
        "code": code,
        "severity": "warning",
        "title": title,
        "message": message,
        "details": detail_list,
    }


class _Alert(NamedTuple):
    """An alert rule that matched a line, a block or the whole log."""
    template: str          # its description, else its pattern
    rule_id: int
    values: dict | None    # placeholder values (alert_text.collect), None without placeholders

    @property
    def text(self) -> str:
        return self.template if self.values is None else alert_text.fill(self.template, self.values)


def _build_alert_warnings(alerts: Iterable[_Alert]) -> list[dict]:
    """One warning per alert text, in first-seen order. Alerts with the same
    description share it: their rule ids (the served analysis attaches those
    rules' tags) and the values of its placeholders are combined."""
    found = {}
    for alert in alerts:
        if not alert.template:
            continue
        # A pattern shown for want of a description is no template: `{2}` is a
        # quantifier there.
        rule_ids, values = found.setdefault((alert.template, alert.values is None), ({}, {}))
        rule_ids[alert.rule_id] = None
        if alert.values:
            alert_text.merge(values, alert.values)

    warnings = []
    for index, ((template, plain), (rule_ids, values)) in enumerate(found.items(), start=1):
        warning = _build_warning(
            code=f"alert_rule_{index}",
            title="Alert rule matched",
            message=template if plain else alert_text.fill(template, values),
        )
        warning["rule_ids"] = list(rule_ids)
        if values:
            # The message quotes the log: untrusted text for the API's readers.
            warning["quotes_log"] = True
        warnings.append(warning)
    return warnings


def _alert_of(rule, collect) -> _Alert:
    """The _Alert of a matched alert rule; `collect(wanted)` reads the values
    of the placeholders its description has, if any."""
    description = (rule.description or "").strip()
    wanted = alert_text.placeholders(description)
    return _Alert(
        description or (rule.source_text or "").strip(), rule.pk, collect(wanted) if wanted else None,
    )


def _wholelog_alert(rule, raw_log_text: str) -> _Alert:
    def collect(wanted):
        if rule.match_type == ClassificationRule.MATCH_REGEX:
            return alert_text.collect(
                wanted, rule.match_type, raw_log_text, compiled=regex_engine.compile(rule.source_text),
            )
        return alert_text.script_values(wanted, _script_groups(rule, raw_log_text, var_name="log"))
    return _alert_of(rule, collect)


def _script_groups(rule, text, var_name="line", features=None):
    """What a script rule hands to its alert text (script_matcher.script_groups)."""
    try:
        code = script_matcher.compile_script(rule.source_text)
    except ValueError:
        return None
    return script_matcher.script_groups(code, text, var_name=var_name, features=features)


def _fired_wholelog_rules(raw_log_text: str, buckets) -> list:
    """The whole-log rules of a matcher set that match the whole log, regex
    rules first."""
    fired = []
    off_statuses = buckets.get("__off_statuses") or ()
    for rule, compiled in buckets.get("__wholelog_regex", []):
        if off_statuses and rule.status in off_statuses:
            continue
        if compiled.search(raw_log_text):
            fired.append(rule)
    for rule, code in buckets.get("__wholelog_script", []):
        if off_statuses and rule.status in off_statuses:
            continue
        matched, _error = script_matcher.run_script(code, raw_log_text, var_name="log")
        if matched:
            fired.append(rule)
    return fired


def _detect_incomplete_log_warning(raw_log_text: str, detected_type: str | None = None) -> dict | None:
    if detected_type is None:
        detected_type = detect_log_type(raw_log_text or "")
    if detected_type not in ANALYZED_LOG_TYPES:
        return None

    end_of_addition_found = bool(FRST_END_OF_ADDITION_RE.search(raw_log_text))
    end_of_frst_found = bool(FRST_END_OF_LOG_RE.search(raw_log_text))

    if detected_type == "FRST":
        is_complete = end_of_frst_found
        expected_endings = ["FRST end marker"]
    elif detected_type == "Addition":
        is_complete = end_of_addition_found
        expected_endings = ["Addition end marker"]
    else:
        is_complete = end_of_frst_found and end_of_addition_found
        expected_endings = ["FRST end marker", "Addition end marker"]

    if is_complete:
        return None

    details = [
        f"Detected log type: {detected_type}",
        f"Expected endings: {', '.join(expected_endings)}",
        f"Addition end found: {'yes' if end_of_addition_found else 'no'}",
        f"FRST end found: {'yes' if end_of_frst_found else 'no'}",
    ]
    return _build_warning(
        "incomplete_logs",
        "Incomplete logs detected",
        "One or more FRST logs appear incomplete. Check that the pasted content includes the full FRST.txt and Addition.txt output.",
        details,
    )


# FRST prints drive lines either bare ("Drive c: ...") or prefixed with the
# physical disk ("Disk 0 - Drive c: ...").
_DRIVE_LINE_RE = re.compile(r"(?:Disk\s+\d+\s*-\s*)?Drive\s")
_DRIVE_LETTER_RE = re.compile(r"Drive\s+([a-zA-Z]):", re.IGNORECASE)
# Some FRST builds emit the unit twice -- `(Total:465.13 GB GB) (Free:61.04 GB GB)`.
# Accepting one or more unit tokens keeps those sizes readable; requiring exactly
# one made both captures fail, so free space came out unknown and every such log
# was reported as "Memory information incomplete".
_DRIVE_FREE_RE = re.compile(r"\(Free:\s*(\d+(?:\.\d+)?)\s*(?:GB\s*)+\)", re.IGNORECASE)
_DRIVE_TOTAL_RE = re.compile(r"\(Total:\s*(\d+(?:\.\d+)?)\s*(?:GB\s*)+\)", re.IGNORECASE)


def _detect_low_memory_warning(raw_log_text: str) -> dict | None:
    usage_percent = None
    total_mb = None
    free_gb = None
    drive_total_gb = None
    drive_free_space_by_letter = {}
    drive_total_space_by_letter = {}
    windows_drive_letter = None
    saw_memory_context = False

    for raw_line in raw_log_text.splitlines():
        line = raw_line.strip()
        if "Percentage of memory in use:" in line:
            saw_memory_context = True
            match = re.search(r"(\d+)", line)
            if match:
                usage_percent = int(match.group(1))
        elif "Total physical RAM:" in line:
            saw_memory_context = True
            match = re.search(r"([\d.]+)", line)
            if match:
                total_mb = float(match.group(1))
        elif _DRIVE_LINE_RE.match(line):
            saw_memory_context = True
            drive_match = _DRIVE_LETTER_RE.search(line)
            free_match = _DRIVE_FREE_RE.search(line)
            total_match = _DRIVE_TOTAL_RE.search(line)
            if drive_match and free_match:
                drive_letter = drive_match.group(1).upper()
                drive_free_space_by_letter[drive_letter] = float(free_match.group(1))
                if total_match:
                    drive_total_space_by_letter[drive_letter] = float(total_match.group(1))
                if re.search(r"\bWindows\b", line, re.IGNORECASE):
                    windows_drive_letter = drive_letter

    system_drive_letter = None
    if windows_drive_letter and windows_drive_letter in drive_free_space_by_letter:
        system_drive_letter = windows_drive_letter
    elif "C" in drive_free_space_by_letter:
        system_drive_letter = "C"

    if system_drive_letter:
        free_gb = drive_free_space_by_letter[system_drive_letter]
        drive_total_gb = drive_total_space_by_letter.get(system_drive_letter)

    if not saw_memory_context:
        return None

    threshold_usage_percent = 80
    threshold_total_ram_gb = 4
    threshold_free_space_percent = 10
    total_gb = total_mb / 1024 if total_mb is not None else None
    reasons = []
    details = []
    low_memory = False

    if total_gb is not None:
        details.append(f"Total RAM: {total_gb:.2f} GB")
        if total_gb < threshold_total_ram_gb:
            low_memory = True
            reasons.append(f"Total physical RAM below {threshold_total_ram_gb} GB")

    if usage_percent is not None:
        details.append(f"RAM usage: {usage_percent}%")
        if usage_percent > threshold_usage_percent:
            low_memory = True
            reasons.append(f"RAM usage above {threshold_usage_percent}%")

    if free_gb is not None:
        if drive_total_gb:
            free_space_percent = free_gb / drive_total_gb * 100
            details.append(
                f"System drive free space: {free_gb:.2f} GB of {drive_total_gb:.2f} GB ({free_space_percent:.1f}%)"
            )
            if free_space_percent < threshold_free_space_percent:
                low_memory = True
                reasons.append(
                    f"Free space on Windows partition below {threshold_free_space_percent}% of drive capacity"
                )
        else:
            details.append(f"System drive free space: {free_gb:.2f} GB")

    if total_mb is None or usage_percent is None or free_gb is None:
        reasons.append("Memory information incomplete")

    if not reasons:
        return None

    title = "Low memory conditions detected" if low_memory else "Memory information incomplete"
    return _build_warning("low_memory", title, "; ".join(reasons), details)


def _detect_multiple_enabled_av_warning(raw_log_text: str) -> dict | None:
    enabled_av_lines = []

    for raw_line in (raw_log_text or "").splitlines():
        line = raw_line.strip()
        if not line.startswith("AV:"):
            continue
        if "(Enabled" not in line:
            continue
        enabled_av_lines.append(line)

    if len(enabled_av_lines) < 2:
        return None

    # Extract unique AV product names (text between "AV: " and the first "(")
    unique_products = {line.split("(")[0].strip() for line in enabled_av_lines}
    if len(unique_products) < 2:
        return None

    return _build_warning(
        "multiple_enabled_av",
        "Multiple enabled antivirus products detected",
        "Multiple AV products are enabled at the same time. Running multiple real-time AV engines can cause conflicts and performance issues.",
        [f"Detected enabled AV entries: {len(enabled_av_lines)}", *enabled_av_lines[:5]],
    )


def _detect_recent_restore_operation_warning(raw_log_text: str) -> dict | None:
    """Detect if a system restore operation occurred in the last 7 days."""
    restore_operations = []
    
    for raw_line in (raw_log_text or "").splitlines():
        line = raw_line.strip()
        # Look for lines containing "Restore Operation"
        if "Restore Operation" not in line:
            continue
        
        # Try to parse datetime from the beginning of the line
        # Expected format: DD-MM-YYYY HH:MM:SS Restore Operation
        match = re.match(r"(\d{2})-(\d{2})-(\d{4})\s+(\d{2}):(\d{2}):(\d{2})\s+.*Restore Operation", line)
        if not match:
            continue
        
        try:
            day, month, year, hour, minute, second = map(int, match.groups())
            restore_dt = datetime(year, month, day, hour, minute, second)
            restore_operations.append(restore_dt)
        except (ValueError, TypeError):
            # Invalid date values, skip
            continue
    
    if not restore_operations:
        return None
    
    # Get the most recent restore operation
    latest_restore = max(restore_operations)
    now = datetime.now()
    time_diff = now - latest_restore
    days_ago = time_diff.days
    
    # Show warning if within the last 7 days
    if days_ago > 7:
        return None
    
    # Calculate fractional days for more precise messaging
    total_hours = time_diff.total_seconds() / 3600
    # Build warning message
    time_str = _when_text(latest_restore, days_ago)
    
    message = f"System restore operation detected {time_str}. This could indicate malware removal attempts."
    details = [
        f"Restore date/time: {latest_restore.strftime('%Y-%m-%d %H:%M:%S')}",
        f"Days ago: {days_ago}",
        f"Total restore operations detected: {len(restore_operations)}",
    ]
    
    return _build_warning(
        "recent_restore_operation",
        "Recent system restore operation detected",
        message,
        details,
    )


_OS_INSTALL_DATE_RE = re.compile(
    r"^Microsoft\s+Windows\b.*?\((?:X64|X86|ARM64)\)\s+"
    r"\((\d{4})-(\d{2})-(\d{2})\s+(\d{2}):(\d{2}):(\d{2})\)\s*$",
    re.IGNORECASE,
)

_OS_INSTALL_CORROBORATING_SIGNS = (
    (r"C:\Windows.old", "C:\\Windows.old present (in-place upgrade leftover, normally removed after ~10 days)"),
    (r"C:\Windows\Panther", "C:\\Windows\\Panther present (Windows setup artifacts directory)"),
    (r"C:\$WINDOWS.~BT", "C:\\$WINDOWS.~BT present (install staging directory)"),
    (r"C:\$WINDOWS.~WS", "C:\\$WINDOWS.~WS present (install staging directory)"),
)

# Top-level user profile folder creation in FRST "One month (created)" entries:
#   2026-05-16 17:47 - 2026-05-16 19:17 - 000000000 ____D C:\Users\caber
_USER_PROFILE_CREATE_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})\s+(\d{2}):(\d{2})\s+-\s+"
    r"\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}\s+-\s+"
    r"\d+\s+[A-Z_]*D[A-Z_]*\s+"
    r"C:\\Users\\([^\\\s]+)\s*$",
    re.IGNORECASE,
)

_ONE_MONTH_CREATED_HEADER = "One month (created)"
_ONE_MONTH_ENTRY_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})\s+(\d{2}):(\d{2})\s+-\s+"
)


def _find_user_profile_created_near_install(raw_log_text: str, install_dt: datetime) -> str | None:
    """Return a non-system username whose profile folder was created within 24h of install."""
    for raw_line in (raw_log_text or "").splitlines():
        match = _USER_PROFILE_CREATE_RE.match(raw_line.strip())
        if not match:
            continue
        try:
            created = datetime(
                int(match.group(1)), int(match.group(2)), int(match.group(3)),
                int(match.group(4)), int(match.group(5)),
            )
        except (ValueError, TypeError):
            continue
        username = match.group(6)
        if username.lower() in SYSTEM_PROFILE_NAMES:
            continue
        if abs((created - install_dt).total_seconds()) <= 24 * 3600:
            return username
    return None


def _find_oldest_one_month_created(raw_log_text: str) -> datetime | None:
    """Return the earliest creation date in FRST's 'One month (created)' section."""
    in_section = False
    earliest = None
    for raw_line in (raw_log_text or "").splitlines():
        line = raw_line.strip()
        if "====" in line:
            if _ONE_MONTH_CREATED_HEADER in line:
                in_section = True
                continue
            if in_section:
                # A subsequent section delimiter ends the "One month (created)" block.
                break
            continue
        if not in_section:
            continue
        match = _ONE_MONTH_ENTRY_RE.match(line)
        if not match:
            continue
        try:
            candidate = datetime(
                int(match.group(1)), int(match.group(2)), int(match.group(3)),
                int(match.group(4)), int(match.group(5)),
            )
        except (ValueError, TypeError):
            continue
        if earliest is None or candidate < earliest:
            earliest = candidate
    return earliest


def _detect_recent_os_install_warning(raw_log_text: str) -> dict | None:
    """Detect if Windows was installed or feature-updated within the last 7 days."""
    install_dt = None
    for raw_line in (raw_log_text or "").splitlines():
        match = _OS_INSTALL_DATE_RE.match(raw_line.strip())
        if not match:
            continue
        try:
            year, month, day, hour, minute, second = map(int, match.groups())
            candidate = datetime(year, month, day, hour, minute, second)
        except (ValueError, TypeError):
            continue
        if install_dt is None:
            install_dt = candidate

    if install_dt is None:
        return None

    now = datetime.now()
    time_diff = now - install_dt
    if time_diff.total_seconds() < 0:
        return None
    days_ago = time_diff.days
    if days_ago > 7:
        return None

    time_str = _when_text(install_dt, days_ago)

    haystack = (raw_log_text or "").lower()
    corroborating = [
        description
        for needle, description in _OS_INSTALL_CORROBORATING_SIGNS
        if needle.lower() in haystack
    ]

    profile_username = _find_user_profile_created_near_install(raw_log_text, install_dt)
    if profile_username:
        corroborating.append(
            f"User profile C:\\Users\\{profile_username} created near install date"
        )

    oldest_created = _find_oldest_one_month_created(raw_log_text)
    if oldest_created is not None and oldest_created.date() == install_dt.date():
        corroborating.append(
            "Oldest file in 'One month (created)' section dates to install day"
        )

    message = (
        f"Windows install or feature-update date is {time_str}. "
    )
    details = []
    if corroborating:
        details.append("Corroborating signs:")
        details.extend(f"  - {sign}" for sign in corroborating)

    return _build_warning(
        "recent_os_install",
        "Recent Windows install or feature update detected",
        message,
        details,
    )


def _build_log_warnings(raw_log_text: str, detected_type: str | None = None) -> list[dict]:
    warnings = []
    for warning in (
        _detect_incomplete_log_warning(raw_log_text, detected_type),
        _detect_low_memory_warning(raw_log_text),
        _detect_multiple_enabled_av_warning(raw_log_text),
        _detect_recent_restore_operation_warning(raw_log_text),
        _detect_recent_os_install_warning(raw_log_text),
    ):
        if warning:
            warnings.append(warning)
    return warnings


_BARE_PATH_RE = re.compile(r"^(?:[A-Za-z]:[\\/]|\\\\[^\\/]+[\\/])")


# The FrstEntry fields a parsed_entry rule stores and matches lines on.
RULE_ENTRY_FIELDS = (
    "entry_type",
    "clsid",
    "name",
    "filepath",
    "filename",
    "company",
    "arguments",
    "file_not_signed",
    "attributes",
    "is_hidden",
)
# Every field parse_rule_line derives from a rule's source text: the entry
# fields plus the normalized path filepath rules match on. Re-parsing a rule
# rewrites exactly these.
REPARSE_FIELDS = (*RULE_ENTRY_FIELDS[:4], "normalized_filepath", *RULE_ENTRY_FIELDS[4:])
_BOOLEAN_RULE_FIELDS = frozenset({"file_not_signed", "is_hidden"})
EMPTY_RULE_FIELDS = {field: (False if field in _BOOLEAN_RULE_FIELDS else "") for field in REPARSE_FIELDS}


def rule_fields_from_entry(entry: ex.FrstEntry) -> dict:
    """The REPARSE_FIELDS values for a parsed FRST entry."""
    fields = {field: getattr(entry, field) for field in RULE_ENTRY_FIELDS}
    fields["normalized_filepath"] = ex.path_key(entry.filepath)
    return fields


def rule_defaults(parsed: dict) -> dict:
    """update_or_create() defaults for a rule from a parse_rule_line dict."""
    return {
        "description": parsed["description"],
        "source_name": parsed["source_name"],
        **{field: parsed[field] for field in REPARSE_FIELDS},
        "is_enabled": True,
    }


def upsert_parsed_rule(parsed: dict, owner_id, log_scope: tuple | None = None) -> tuple:
    """Create or update the rule a parse_rule_line dict describes: ``(rule, created)``.

    A new rule gets its match type's default priority (ClassificationRule.save)
    and the log type scope `log_scope` (`(all_log_types, log_types)`), by
    default its match type's (log_types.default_rule_scope). An existing rule
    keeps its scope.
    """
    # Always the plain rule: a rule with the same text but conditions is
    # another rule (condition_key), and so is a whole-log one, or one of the
    # other match unit.
    rule, created = ClassificationRule.objects.update_or_create(
        owner_id=owner_id,
        status=parsed["status"],
        match_type=parsed["match_type"],
        source_text=parsed["source_text"],
        whole_log=False,
        condition_key="",
        match_unit=parsed.get("match_unit", ClassificationRule.MATCH_UNIT_LINE),
        defaults=rule_defaults(parsed),
    )
    if created:
        all_log_types, log_types = log_scope or default_rule_scope(
            parsed["match_type"], entry_type=parsed.get("entry_type", ""),
        )
        if (rule.all_log_types, rule.log_types) != (all_log_types, list(log_types)):
            rule.all_log_types, rule.log_types = all_log_types, list(log_types)
            # updated_at too: it is what other processes' rule pools see change (on SQLite).
            rule.save(update_fields=["all_log_types", "log_types", "updated_at"])
    return rule, created


_RULE_PREFIXES = ("EXACT:", "SUBSTRING:", "REGEX:", "FILEPATH:")


def parse_rule_line(raw_line: str, status: str, source_name: str = "", *, match_unit: str = "line") -> dict | None:
    """The rule a line (or with `match_unit` "block", a block) of a log becomes.

    A line: a parsed rule when an FRST extractor reads it, a file path rule
    for a bare path, else an exact rule (or the match type its EXACT: /
    SUBSTRING: / REGEX: / FILEPATH: prefix names).

    A block (its lines, log_layout.normalize_block_text): a parsed rule of a
    Spor type when spor_extractors reads it, else a block of one line is
    read like a line, and any other block becomes an exact rule.
    """
    if match_unit == ClassificationRule.MATCH_UNIT_BLOCK:
        return _parse_rule_block(raw_line, status, source_name)

    line = (raw_line or "").strip()
    if not line:
        return None

    if status not in VALID_STATUSES:
        raise ValueError(f"Invalid status: {status}")

    core, description = _line_core_and_description(line)
    if not core:
        return None

    match_type = ClassificationRule.MATCH_EXACT
    source_text = core

    rule_data = {
        "status": status,
        "match_type": match_type,
        "source_text": source_text,
        "description": description,
        "source_name": source_name,
        "match_unit": ClassificationRule.MATCH_UNIT_LINE,
        **EMPTY_RULE_FIELDS,
    }

    if core.startswith("EXACT:"):
        rule_data["match_type"] = ClassificationRule.MATCH_EXACT
        rule_data["source_text"] = core[len("EXACT:") :].strip()
        return rule_data

    if core.startswith("SUBSTRING:"):
        rule_data["match_type"] = ClassificationRule.MATCH_SUBSTRING
        rule_data["source_text"] = core[len("SUBSTRING:") :].strip()
        return rule_data

    if core.startswith("REGEX:"):
        rule_data["match_type"] = ClassificationRule.MATCH_REGEX
        rule_data["source_text"] = core[len("REGEX:") :].strip()
        return rule_data

    if core.startswith("FILEPATH:"):
        path = core[len("FILEPATH:") :].strip()
        rule_data["match_type"] = ClassificationRule.MATCH_FILEPATH
        rule_data["source_text"] = path
        rule_data["filepath"] = path
        rule_data["normalized_filepath"] = ex.path_key(path)
        return rule_data

    parsed_entry = ex.get_frst_entry(core)
    if parsed_entry:
        rule_data["match_type"] = ClassificationRule.MATCH_PARSED_ENTRY
        rule_data["source_text"] = core
        rule_data.update(rule_fields_from_entry(parsed_entry))
        if not rule_data["description"]:
            rule_data["description"] = parsed_entry.description
        return rule_data

    fallback_path = ex.extract_any_frst_path(core)
    if fallback_path:
        rule_data["match_type"] = ClassificationRule.MATCH_FILEPATH
        rule_data["source_text"] = fallback_path
        rule_data["filepath"] = fallback_path
        rule_data["normalized_filepath"] = ex.path_key(fallback_path)
        return rule_data

    # Bare path (no FRST line shape): `C:\foo\bar` or `\\server\share\foo` — treat
    # as a filepath rule so the import flow and the re-parse don't silently
    # downgrade these to exact. A path with details after " => " (a Spor
    # file line) is no bare path: the whole line would be stored as the path.
    if _BARE_PATH_RE.match(core) and " => " not in core:
        rule_data["match_type"] = ClassificationRule.MATCH_FILEPATH
        rule_data["source_text"] = core
        rule_data["filepath"] = core
        rule_data["normalized_filepath"] = ex.path_key(core)

    return rule_data


def _parse_rule_block(raw_text: str, status: str, source_name: str) -> dict | None:
    text = log_layout.normalize_block_text(raw_text)
    if not text:
        return None
    if status not in VALID_STATUSES:
        raise ValueError(f"Invalid status: {status}")
    lines = text.split("\n")
    entry = spor_extractors.parse_block(lines)
    if entry is not None:
        return {
            "status": status,
            "match_type": ClassificationRule.MATCH_PARSED_ENTRY,
            "source_text": text,
            "description": "",
            "source_name": source_name,
            "match_unit": ClassificationRule.MATCH_UNIT_BLOCK,
            **rule_fields_from_entry(entry),
        }
    if len(lines) == 1 or text.startswith(_RULE_PREFIXES):
        parsed = parse_rule_line(text, status, source_name)
        if parsed is not None:
            parsed["match_unit"] = ClassificationRule.MATCH_UNIT_BLOCK
        return parsed
    return {
        "status": status,
        "match_type": ClassificationRule.MATCH_EXACT,
        "source_text": text,
        "description": "",
        "source_name": source_name,
        "match_unit": ClassificationRule.MATCH_UNIT_BLOCK,
        **EMPTY_RULE_FIELDS,
    }


def parse_rule_for_line(line: str, status: str, source_name: str = "", *, log_type=None,
                        block_text: str | None = None) -> dict | None:
    """The rule an analyzer line becomes when its status is set: in a Spor log
    a block that spor_extractors reads (`block_text`: the block the line is
    in, its stripped lines, which the analyzer sends for the lines of a
    block it read an entry from) becomes a parsed block rule of its Spor
    type. Any other Spor line that names a path (a TIMELINE file, a
    "loaded:" or "file:" line) becomes a file path rule for it, where
    parse_rule_line would make an exact rule of the line, time and user name
    included; every other line parse_rule_line's rule for it."""
    if rule_scope_log_type(log_type) != LOG_TYPE_SPOR:
        return parse_rule_line(line, status, source_name)
    # The aggressive-whitelist mark at a line's end is no part of the line's rule.
    line = strip_aggr_mark((line or "").strip())
    block_text = strip_aggr_mark(block_text) if block_text else block_text
    line_value = line
    lines = []
    if block_text:
        text = log_layout.normalize_block_text(block_text)
        lines = text.split("\n") if text else []
        # A sub-line naming another file ("file:", "module:") is no part of
        # the entry: it keeps its own line rule.
        own_line = line_value in lines and not spor_extractors.is_entry_line(
            line_value, sub_line=lines.index(line_value) > 0,
        )
        if lines and not own_line and spor_extractors.parse_block(lines) is not None:
            return parse_rule_line(text, status, source_name, match_unit=ClassificationRule.MATCH_UNIT_BLOCK)
    parsed = parse_rule_line(line, status, source_name)
    # A Spor line's path is the one the analyzer matches file path rules on
    # (spor_path): FRST's path guesses would read "C:\x.sys => sha256, ..."
    # as a path, details and all.
    if parsed and parsed["match_type"] in (ClassificationRule.MATCH_EXACT, ClassificationRule.MATCH_FILEPATH):
        sub_line = lines.index(line_value) > 0 if line_value in lines else None
        path = spor_extractors.line_path(line_value, sub_line=sub_line)
        # A clean rule for an excluded path would not match this very line.
        excluded = spor_extractors.argument_lines([line_value])[0] and is_excluded_path_rule(status, ex.path_key(path))
        if path and path != parsed.get("filepath") and not excluded:
            return parse_rule_line(f"FILEPATH:{path}", status, source_name)
    return parsed


def import_rules_from_lines(lines: Iterable[str], status: str, source_name: str = "", owner=None) -> dict:
    """Rules from lines of text, one rule per line (line rules only)."""
    created = 0
    updated = 0
    skipped = 0
    invalid = 0
    errors = []
    owner_id = owner.id if owner is not None else get_default_rule_owner_id()

    for raw_line in lines:
        try:
            parsed = parse_rule_line(raw_line, status=status, source_name=source_name)
            if not parsed:
                skipped += 1
                continue

            _rule, is_created = upsert_parsed_rule(parsed, owner_id)
            if is_created:
                created += 1
            else:
                updated += 1
        except Exception as exc:  # pragma: no cover - defensive for admin uploads
            invalid += 1
            errors.append(f"{raw_line}: {exc}")

    return {
        "created": created,
        "updated": updated,
        "skipped": skipped,
        "invalid": invalid,
        "errors": errors,
        "total": created + updated + skipped + invalid,
    }


logger = logging.getLogger(__name__)

# (rule_set_key, scope log type) -> (buckets, loaded at (monotonic), rules_version when loaded).
# The log type is rule_scope_log_type()'s value: None holds every rule of the set.
_rule_buckets_cache: dict = {}
_RULE_BUCKETS_CACHE_TTL = 60


def _current_rules_version():
    """SiteConfig.rules_version, or None when it cannot be read (no DB access)."""
    try:
        return SiteConfig.objects.filter(pk=1).values_list('rules_version', flat=True).first() or 0
    except Exception:
        return None


def _bump_rules_version() -> None:
    """Tell the other worker processes their cached buckets are stale.

    Inside a transaction the bump becomes visible with the rule change it
    belongs to, on commit. The savepoint keeps a failure here from breaking a
    caller's transaction.
    """
    try:
        with transaction.atomic():
            SiteConfig.update_solo(rules_version=F('rules_version') + 1)
    except Exception:
        logger.warning('Could not bump rules_version; other workers keep their rule buckets up to %ss.',
                       _RULE_BUCKETS_CACHE_TTL, exc_info=True)


def invalidate_rule_buckets_cache(rule_set_key: str | None = None) -> None:
    """Drop one rule set's cached buckets (every log type), or all of them when
    `rule_set_key` is None.

    Clears the dict in place so that callers holding a reference to the module
    attribute (e.g. tests) observe the change. Also bumps
    SiteConfig.rules_version, which makes every other worker process reload
    its buckets (all keys) on its next analysis.
    """
    if rule_set_key is None:
        _rule_buckets_cache.clear()
        from django.db import connection
        if connection.vendor != 'postgresql':
            # Without a row version the pools' stamps miss bulk updates.
            _rule_pools.clear()
    else:
        # list() snapshots the keys in one step: other threads insert entries.
        for key in [key for key in list(_rule_buckets_cache) if key[0] == rule_set_key]:
            _rule_buckets_cache.pop(key, None)
    _bump_rules_version()


def reparse_rules(queryset, *, apply: bool = False):
    """Re-parse each rule's `source_text` and report (or write) field diffs.

    Never changes `match_type` — `parse_rule_line` defaults to EXACT when it
    can't recognize a line, and silently flipping `parsed_entry` → `exact` would
    destroy the rule's matching semantics. Rules whose re-parse yields a
    different `match_type` are left untouched and counted under `match_type_skip`.

    Returns a dict with counts and a list of per-rule diffs. Used by both the
    `reparse_rules` management command and the admin action.
    """
    diffs = []
    unchanged = 0
    unparseable = 0
    match_type_skip = 0

    for rule in queryset.iterator():
        parsed = parse_rule_line(rule.source_text, rule.status, rule.source_name, match_unit=rule.match_unit)
        if parsed is None:
            unparseable += 1
            continue

        if parsed.get("match_type") != rule.match_type:
            match_type_skip += 1
            continue

        per_field = {}
        for field in REPARSE_FIELDS:
            old_value = getattr(rule, field)
            new_value = parsed.get(field)
            if old_value != new_value:
                per_field[field] = (old_value, new_value)

        if not per_field:
            unchanged += 1
            continue

        diffs.append({"rule": rule, "fields": per_field})

        if apply:
            from django.db import transaction as _txn

            with _txn.atomic():
                for field in REPARSE_FIELDS:
                    setattr(rule, field, parsed.get(field))
                rule.save(update_fields=[*REPARSE_FIELDS, "updated_at"])

    if apply and diffs:
        invalidate_rule_buckets_cache()

    return {
        "changed": len(diffs),
        "unchanged": unchanged,
        "unparseable": unparseable,
        "match_type_skip": match_type_skip,
        "diffs": diffs,
    }


def convert_exact_rules_to_parsed(queryset, entry_types):
    """Turn exact rules into parsed rules where their `source_text` now parses as
    one of `entry_types`.

    Exact rules are what a line becomes while no extractor understands it. Once
    one does, the same line saved today would be a parsed rule, which also
    matches the entry in other logs (other user, other casing). `reparse_rules`
    deliberately never changes `match_type`, so this is the explicit step for it.
    A rule whose parsed twin (same owner, status, text, whole_log) already exists
    is deleted instead, which keeps the unique constraint intact.

    Returns {"converted": n, "deleted": n}.
    """
    converted = 0
    deleted = 0
    model = queryset.model

    for rule in queryset.filter(match_type=ClassificationRule.MATCH_EXACT).iterator():
        # A line rule never becomes a Spor rule: those read a whole block.
        parsed = parse_rule_line(rule.source_text, rule.status, rule.source_name, match_unit=rule.match_unit)
        if (
            parsed is None
            or parsed["match_type"] != ClassificationRule.MATCH_PARSED_ENTRY
            or parsed["entry_type"] not in entry_types
        ):
            continue

        twin_exists = (
            model.objects
            .filter(
                owner_id=rule.owner_id,
                status=rule.status,
                match_type=ClassificationRule.MATCH_PARSED_ENTRY,
                source_text=rule.source_text,
                whole_log=rule.whole_log,
                condition_key=rule.condition_key,
                match_unit=rule.match_unit,
            )
            .exclude(pk=rule.pk)
            .exists()
        )
        if twin_exists:
            rule.delete()
            deleted += 1
            continue

        # A rule still on the exact-line default moves to the parsed default; a
        # priority the user picked is kept.
        exact_default = ClassificationRule.default_priority_for(ClassificationRule.MATCH_EXACT)
        if rule.priority is None or rule.priority == exact_default:
            rule.priority = ClassificationRule.default_priority_for(ClassificationRule.MATCH_PARSED_ENTRY)
        rule.match_type = ClassificationRule.MATCH_PARSED_ENTRY
        for field in REPARSE_FIELDS:
            setattr(rule, field, parsed.get(field))
        rule.save(update_fields=["match_type", "priority", *REPARSE_FIELDS, "updated_at"])
        converted += 1

    if converted or deleted:
        invalidate_rule_buckets_cache()

    return {"converted": converted, "deleted": deleted}


def find_rule_duplicates(queryset):
    """Group rules whose comparison-relevant fields AND status are identical.

    Returns a list of groups; each group is a list of >=2 ClassificationRule
    objects sharing the same matching identity. Used by both the admin
    "Find duplicates" view and the `find_duplicates` management command.

    Parsed-entry rules group on the FrstEntry.__eq__ field set (with CLSID
    omitted from the key for SYSTEM_SPECIFIC_CLSID_TYPES). Filepath rules
    group on normalized_filepath alone. The two never collide because the
    group key starts with match_type.
    """
    from collections import defaultdict

    groups = defaultdict(list)
    for rule in queryset.iterator():
        # Rules that differ in their conditions, parsed-type restriction, match
        # unit or alert colouring behave differently: no duplicates.
        behaviour = (rule.condition_key, tuple(rule.only_entry_types or ()), rule.match_unit, rule.color_match)
        if rule.match_type == ClassificationRule.MATCH_PARSED_ENTRY:
            clsid = (
                "" if rule.entry_type in ex.SYSTEM_SPECIFIC_CLSID_TYPES
                else (rule.clsid or "").lower()
            )
            key = (
                rule.match_type,
                rule.status,
                behaviour,
                rule.entry_type or "",
                clsid,
                rule.name or "",
                (rule.filepath or "").lower(),
                (rule.filename or "").lower(),
                bool(rule.file_not_signed),
                bool(rule.is_hidden),
                rule.company or "",
                rule.arguments or "",
                rule.attributes or "",
            )
        elif rule.match_type == ClassificationRule.MATCH_FILEPATH:
            normalized = (rule.normalized_filepath or "").strip().lower()
            if not normalized:
                continue
            key = (rule.match_type, rule.status, behaviour, normalized)
        else:
            continue
        groups[key].append(rule)

    return [
        sorted(rules, key=lambda r: r.id)
        for rules in groups.values()
        if len(rules) >= 2
    ]


def _without_statuses(buckets, off_statuses):
    """`buckets` for a helper who turned `off_statuses` off: the same matcher
    sets, marked so that no rule of such a status matches. Only the dicts that
    carry the mark are copied; the cached buckets other viewers use stay as
    they are."""
    marked = {**buckets, "__off_statuses": off_statuses}
    if buckets.get("__block") is not None:
        marked["__block"] = {**buckets["__block"], "__off_statuses": off_statuses}
    if buckets.get("__conditional") is not None:
        marked["__conditional"] = _without_statuses(buckets["__conditional"], off_statuses)
    return marked


def _get_cached_rule_buckets(rule_set_key: str = SHARED_RULE_SET_KEY, log_type: str | None = None):
    rule_set_key, off_statuses = split_viewer_key(rule_set_key)
    if off_statuses:
        return _without_statuses(_get_cached_rule_buckets(rule_set_key, log_type), off_statuses)
    # Read the version before loading, so a rule saved mid-load leaves this
    # entry tagged with the old version and reloaded next time.
    version = _current_rules_version()
    now = time.monotonic()
    cache_key = (rule_set_key, rule_scope_log_type(log_type))
    entry = _rule_buckets_cache.get(cache_key)
    if entry is not None and (now - entry[1]) < _RULE_BUCKETS_CACHE_TTL and entry[2] == version:
        return entry[0]
    buckets = _load_rule_buckets(rule_set_key, log_type)
    _rule_buckets_cache[cache_key] = (buckets, now, version)
    return buckets


def _get_cached_fact_buckets(rule_set_key: str = SHARED_RULE_SET_KEY, log_type: str | None = None):
    """Buckets that find only the facts of fact rules (_load_fact_buckets),
    cached like _get_cached_rule_buckets and dropped with them."""
    version = _current_rules_version()
    now = time.monotonic()
    cache_key = (rule_set_key, rule_scope_log_type(log_type), '__facts_only')
    entry = _rule_buckets_cache.get(cache_key)
    if entry is not None and (now - entry[1]) < _RULE_BUCKETS_CACHE_TTL and entry[2] == version:
        return entry[0]
    buckets = _load_fact_buckets(rule_set_key, log_type)
    _rule_buckets_cache[cache_key] = (buckets, now, version)
    return buckets


def _load_fact_buckets(rule_set_key: str = SHARED_RULE_SET_KEY, log_type: str | None = None):
    """A rule set's buckets with its fact rules alone: no classification rules,
    so no tag source can find a fact. Enough for find_facts where the facts
    asked about have fact rules only (rule previews); compiled in a moment,
    while the whole rule set takes seconds."""
    exclusions = _load_parsed_filepath_exclusions()
    buckets = _new_buckets(exclusions)
    buckets["__conditional"] = None
    buckets["__rule_conditions"] = {}
    buckets["__conditions_need_layout"] = False
    buckets["__conditions_use_tags"] = False
    _load_fact_sources(buckets, rule_set_key, log_type, exclusions)
    buckets["__fact_tag_sources"] = {}
    return buckets


def _warm_rule_buckets(rule_set_key: str = SHARED_RULE_SET_KEY, log_type: str | None = None) -> float:
    """Load a rule set's buckets into the cache unless current ones are there.
    The seconds the load took; 0.0 when the cached buckets were used (the
    version check alone is not a load)."""
    cache_key = (rule_set_key, rule_scope_log_type(log_type))
    before = _rule_buckets_cache.get(cache_key)
    started = time.monotonic()
    _get_cached_rule_buckets(rule_set_key, log_type)
    if _rule_buckets_cache.get(cache_key) is before:
        return 0.0
    return time.monotonic() - started


def rule_frst_entry(rule) -> ex.FrstEntry:
    """The FrstEntry a parsed_entry rule matches lines against.

    `rule` is a saved ClassificationRule or a `parse_rule_line` dict. The analyzer
    and the rule dry run both build their entry here, so they cannot disagree on
    which fields take part in a match.
    """
    if isinstance(rule, dict):
        values = {field: rule.get(field) for field in RULE_ENTRY_FIELDS}
    else:
        values = {field: getattr(rule, field) for field in RULE_ENTRY_FIELDS}
    return ex.FrstEntry(**{field: value for field, value in values.items() if value is not None})


def _rule_set_queryset(model, rule_set_key: str = SHARED_RULE_SET_KEY, log_type: str | None = None):
    """The enabled rules of `model` in a rule set, scoped to `log_type`.

    A private set is one owner's rules; the shared set is the rules of owners
    in shared mode and of owners with no profile row (covers the
    rule_owner_fallback system user and any historical accounts). With a
    `log_type`, only rules whose log type scope covers it are returned (see
    log_types.rule_applies_to; None or 'Unknown' returns every rule).
    """
    qs = _rule_set_rules(model, rule_set_key)
    scope_log_type = rule_scope_log_type(log_type)
    return qs if scope_log_type is None else [rule for rule in qs if rule.applies_to_log_type(scope_log_type)]


def _rule_set_rules(model, rule_set_key: str = SHARED_RULE_SET_KEY):
    """The enabled rules of `model` in a rule set, of every log type scope."""
    qs = model.objects.filter(is_enabled=True).select_related('owner')
    scope, scope_user_id = parse_rule_set_key(rule_set_key)
    if scope == 'private':
        return qs.filter(owner_id=scope_user_id)
    return qs.filter(shared_rule_owners_q())


# rule_set_key -> {pk: (stamp, rule)}: this process's copy of each rule set's
# enabled classification rules, which every bucket load of the set (any log
# type) reads. Fetching and building ~27k rule objects takes seconds, so a
# load asks only for each rule's stamp (_rule_stamps, a fraction of that) and
# fetches the rules that are new or whose stamp changed. Rule objects in here
# are never changed in place: a changed rule is a new object.
_rule_pools: dict = {}
# More changed rules than this are fetched by one query for the whole set
# rather than by primary keys (below SQLite's old limit of 999 parameters).
_POOL_REFETCH_ALL_OVER = 900


def _rule_load_order(rule):
    """ClassificationRule.Meta.ordering, the order the rules were loaded in
    before the pools: whole-log alerts are reported in it. NULL priorities
    sort first, as PostgreSQL puts them in a descending order."""
    priority = rule.priority
    return (priority is not None, -(priority or 0), rule.status, rule.match_type, rule.source_text, rule.pk)


def _rule_stamps(rule_set_key: str) -> dict:
    """pk -> a stamp of each rule of the set that changes when the rule does,
    and when its owner is renamed (the analysis shows the owner's name).

    On PostgreSQL every write of a row, bulk updates included, makes a new
    row version: a new location (ctid), and the writing transaction's id
    (xmin), which keeps a reused location apart. Elsewhere updated_at changes
    with every save, and owner_id with the one bulk update of rules (admin
    owner reassignment)."""
    from django.db import connection
    qs = _rule_set_rules(ClassificationRule, rule_set_key).select_related(None).order_by()
    if connection.vendor == 'postgresql':
        from django.db.models.expressions import RawSQL
        table = ClassificationRule._meta.db_table
        qs = qs.annotate(_row_version=RawSQL(f'"{table}"."xmin"::text || "{table}"."ctid"::text', ()))
        fields = ('pk', '_row_version', 'owner__username')
    else:
        fields = ('pk', 'updated_at', 'owner_id', 'owner__username')
    return {row[0]: row[1:] for row in qs.values_list(*fields)}


def _pooled_rules(rule_set_key: str = SHARED_RULE_SET_KEY) -> list:
    """The enabled classification rules of a rule set (in _rule_load_order),
    from _rule_pools after fetching the ones that changed since the last call."""
    stamps = _rule_stamps(rule_set_key)
    pool = _rule_pools.get(rule_set_key, {})
    new_pool = {}
    stale = set()
    for pk, stamp in stamps.items():
        entry = pool.get(pk)
        if entry is not None and entry[0] == stamp:
            new_pool[pk] = entry
        else:
            stale.add(pk)
    if stale:
        qs = _rule_set_rules(ClassificationRule, rule_set_key)
        if len(stale) <= _POOL_REFETCH_ALL_OVER:
            qs = qs.filter(pk__in=stale)
        for rule in qs:
            if rule.pk in stale:
                # The path is the slow part of indexing a rule: worked out once.
                rule._path_key = _rule_path(rule)
                new_pool[rule.pk] = (stamps[rule.pk], rule)
        # A stale pk not fetched was deleted or left the set in between.
    _rule_pools[rule_set_key] = new_pool
    return sorted((entry[1] for entry in new_pool.values()), key=_rule_load_order)


def forget_pooled_rule(pk) -> None:
    """Drop rule `pk` from every pool: it was saved or deleted in this process.
    The stamps would notice too, except a rolled-back test reusing the pk
    within one clock tick (on SQLite, whose ids repeat after a rollback)."""
    for pool in list(_rule_pools.values()):
        pool.pop(pk, None)


def _new_buckets(parsed_filepath_exclusions, regex_by_rule_id=None) -> dict:
    """An empty matcher set. `regex_by_rule_id` is shared between sets whose
    rules come from the same table (the paint cache is keyed by pk)."""
    return {
        ClassificationRule.MATCH_EXACT: [],
        ClassificationRule.MATCH_SUBSTRING: [],
        ClassificationRule.MATCH_REGEX: [],
        ClassificationRule.MATCH_FILEPATH: [],
        ClassificationRule.MATCH_PARSED_ENTRY: [],
        ClassificationRule.MATCH_SCRIPT: [],
        # path key -> [(rule, path, parsed_fallback)]: lines are matched by
        # lookup, not by scanning every rule.
        "__filepath_index": {},
        # Exact rules by stripped source text; substring rules as a literal
        # re2 Set plus the ones it could not take (see _index_line_lookups).
        "__exact_index": {},
        "__substring_set": None,
        "__substring_set_rules": [],
        "__substring_rest": [],
        "__parsed_entry_index": {},
        "__parsed_filepath_exclusions": parsed_filepath_exclusions,
        "__regex_set": None,
        "__regex_set_rules": [],
        # rule pk -> compiled pattern (or None), for locating a regex rule's match
        # when painting. Filled lazily by _regex_match_ranges, see there.
        "__regex_by_rule_id": {} if regex_by_rule_id is None else regex_by_rule_id,
        "__wholelog_regex": [],
        "__wholelog_script": [],
        # The rules that test whole blocks (match_unit "block"), None without any:
        # see _index_block_rules.
        "__block": None,
    }


def _load_parsed_filepath_exclusions() -> set:
    return {
        (path or "").strip().lower()
        for path in ParsedFilepathExclusion.objects.filter(is_enabled=True).values_list(
            "normalized_filepath",
            flat=True,
        )
        if path
    }


def _load_rule_buckets(rule_set_key: str = SHARED_RULE_SET_KEY, log_type: str | None = None):
    """Index the enabled rules of a rule set by matcher.

    With a `log_type`, only rules whose log type scope covers it are loaded
    (see log_types.rule_applies_to; None or 'Unknown' loads every rule). The
    parsed rules of other scopes still match through their file path, as the
    weak fallback (_index_path_fallbacks).
    """
    scope_log_type = rule_scope_log_type(log_type)
    exclusions = _load_parsed_filepath_exclusions()
    buckets = _new_buckets(exclusions)
    plain, conditional, out_of_scope = [], [], []
    for rule in _pooled_rules(rule_set_key):
        if scope_log_type is not None and not rule.applies_to_log_type(scope_log_type):
            out_of_scope.append(rule)
        else:
            (conditional if rule.condition_key else plain).append(rule)
    # Only rules without conditions are in the main set, so everything that
    # reads it (rule previews, the analyzer review, line search) sees exactly
    # the rules it always saw.
    _index_rules(buckets, plain)
    _index_path_fallbacks(buckets, out_of_scope)
    _load_conditional_rules(buckets, conditional, exclusions)
    _load_fact_sources(buckets, rule_set_key, log_type, exclusions)
    return buckets


class _Condition(NamedTuple):
    """One condition of a rule: on a fact, or (tag_id set, fact_id None) on a
    tag; `fact_name` is the fact's or the tag's name."""
    fact_id: int | None
    fact_name: str
    require: bool
    scope: str
    tag_id: int | None = None


def _load_conditional_rules(buckets, rules, exclusions):
    """Add the rules with conditions as a matcher set of their own:

    - `__conditional`: None without such rules. Classification rules like the
      main set, so they share its paint cache.
    - `__rule_conditions`: rule pk -> [_Condition].
    - `__conditions_need_layout`: some condition looks at a block or section.
    - `__conditions_use_tags`: some condition names a tag.
    """
    buckets["__conditional"] = None
    buckets["__rule_conditions"] = {}
    buckets["__conditions_need_layout"] = False
    buckets["__conditions_use_tags"] = False
    if not rules:
        return
    by_rule = {}
    conditions = RuleCondition.objects.filter(rule__in=[rule.pk for rule in rules]).select_related('fact', 'tag')
    for condition in conditions:
        name = condition.tag.name if condition.tag_id is not None else condition.fact.name
        by_rule.setdefault(condition.rule_id, []).append(_Condition(
            condition.fact_id, name, condition.polarity == RuleCondition.POLARITY_REQUIRE,
            condition.scope, condition.tag_id,
        ))
        if condition.scope != RuleCondition.SCOPE_LOG:
            buckets["__conditions_need_layout"] = True
        if condition.tag_id is not None:
            buckets["__conditions_use_tags"] = True
    # A rule with a condition_key but no condition rows is inconsistent; it
    # must not apply unconditionally, so it is left out.
    rules = [rule for rule in rules if rule.pk in by_rule]
    if not rules:
        return
    conditional = _new_buckets(exclusions, regex_by_rule_id=buckets["__regex_by_rule_id"])
    _index_rules(conditional, rules)
    buckets["__conditional"] = conditional
    buckets["__rule_conditions"] = by_rule


class _TagSource(NamedTuple):
    fact_id: int
    statuses: frozenset   # empty: any status
    decided_only: bool
    include_fallback: bool


def _load_fact_sources(buckets, rule_set_key, log_type, exclusions):
    """Add what finds facts to a rule set's buckets:

    - `__facts`: the fact rules of the rule set, as a matcher set of their own
      (None without fact rules). Their pks share nothing with classification
      rules, so they get their own paint cache, and only file path fact rules
      match through a path: a fact must not come from a weak path fallback.
    - `__fact_tag_sources`: classification rule pk -> [_TagSource], for the
      rules that carry a tag some fact counts.
    - `__tag_finder`: where rule conditions find tags (TagFinder), or None
      when no condition names a tag.
    """
    buckets["__tag_finder"] = load_tag_finder() if buckets.get("__conditions_use_tags") else None
    fact_rules = list(_rule_set_queryset(FactRule, rule_set_key, log_type))
    fact_buckets = None
    if fact_rules:
        fact_buckets = _new_buckets(exclusions)
        _index_rules(fact_buckets, fact_rules, require_status=False, filepath_fallback=False)
    buckets["__facts"] = fact_buckets
    # What each fact's rules in these buckets are, as of when they were saved:
    # rule previews key facts found from a log's content by it.
    stamps = {}
    for rule in fact_rules:
        stamps.setdefault(rule.fact_id, []).append((rule.pk, rule.updated_at.isoformat() if rule.updated_at else ''))
    buckets["__fact_rule_stamps"] = {fact_id: tuple(sorted(items)) for fact_id, items in stamps.items()}

    by_rule = {}
    sources = list(FactTagSource.objects.values_list(
        'fact_id', 'tag_id', 'statuses', 'mode', 'include_filepath_fallback',
    ))
    if sources:
        from .tagging import implying_tags, tag_implications

        # A source tag counts the rules carrying it or any tag implying it.
        implying = implying_tags({source[1] for source in sources}, tag_implications())
        rules_by_carried_tag = {}
        for rule_id, tag_id in ClassificationRule.tags.through.objects.filter(
            ruletag_id__in=set().union(*implying.values()),
        ).values_list('classificationrule_id', 'ruletag_id'):
            rules_by_carried_tag.setdefault(tag_id, set()).add(rule_id)
        rules_by_tag = {
            tag_id: set().union(*(rules_by_carried_tag.get(carried, ()) for carried in carriers))
            for tag_id, carriers in implying.items()
        }
        for fact_id, tag_id, statuses, mode, include_fallback in sources:
            source = _TagSource(
                fact_id, frozenset(statuses or ()), mode == FactTagSource.MODE_DECIDED, include_fallback,
            )
            for rule_id in sorted(rules_by_tag.get(tag_id, ())):
                by_rule.setdefault(rule_id, []).append(source)
    buckets["__fact_tag_sources"] = by_rule


class TagFinder(NamedTuple):
    """Where rule conditions find tags in a log: where a rule carrying the tag
    (or a tag implying it) decided a line or, as a whole-log alert rule,
    fired, and where a built-in tag's warning fired. Tags found by their own
    line matching (RuleTag.match_log_lines) or centralbox are left out: they
    are read from a finished analysis, after the conditional rules ran.
    Like the tags the log page shows, a rule deciding a line through a parsed
    rule's file path fallback counts (unlike a fact tag source's default).

    - `by_rule`: rule pk -> frozenset of the tag ids it makes found. Rules
      with conditions are left out: they never find anything (no cycles).
    - `by_code`: warning code -> frozenset of tag ids (built-in tags).
    """
    by_rule: dict
    by_code: dict

    def without_rule(self, rule_id):
        """This finder with rule `rule_id` finding nothing: a rule previewed
        with conditions becomes conditional when saved, and then finds none."""
        if rule_id is None or rule_id not in self.by_rule:
            return self
        return TagFinder({key: tags for key, tags in self.by_rule.items() if key != rule_id}, self.by_code)

    def record_line(self, facts, index, rule_ids):
        """Record the tags of the rules `rule_ids` that decided line `index`."""
        for rule_id in rule_ids:
            for tag_id in self.by_rule.get(rule_id, ()):
                facts.tags.add(tag_id, index)

    def record_wholelog(self, facts, rule_ids=(), warnings=()):
        """Record the tags of fired whole-log rules and of warnings, as tags
        about the whole log."""
        for rule_id in rule_ids:
            for tag_id in self.by_rule.get(rule_id, ()):
                facts.tags.add(tag_id)
        for warning in warnings:
            code = warning.get("code") if isinstance(warning, dict) else None
            for tag_id in self.by_code.get(code, ()):
                facts.tags.add(tag_id)


def load_tag_finder() -> TagFinder:
    """The TagFinder of the current rules and tags (a few queries)."""
    from .models import RuleTag
    from .tagging import tag_implications, with_implied

    implications = tag_implications()
    carried = {}
    for rule_id, tag_id in ClassificationRule.tags.through.objects.filter(
        classificationrule__condition_key="",
    ).values_list("classificationrule_id", "ruletag_id"):
        carried.setdefault(rule_id, set()).add(tag_id)
    by_rule = {rule_id: frozenset(with_implied(tag_ids, implications)) for rule_id, tag_ids in carried.items()}
    by_code = {
        code: frozenset(with_implied({tag_id}, implications))
        for tag_id, code in RuleTag.objects.exclude(builtin_code=None).values_list("pk", "builtin_code")
    }
    return TagFinder(by_rule, by_code)


def _rule_path(rule) -> str:
    """The path key a rule matches lines through ('' without one): its stored
    path, else the path in its one-line source text."""
    pooled = rule.__dict__.get("_path_key")  # set by _pooled_rules
    if pooled is not None:
        return pooled
    rule_path = (rule.normalized_filepath or "").strip().lower()
    if not rule_path and rule.filepath:
        rule_path = ex.path_key(rule.filepath)
    if not rule_path and rule.source_text and "\n" not in rule.source_text:
        source_path = ex.extract_any_frst_path(rule.source_text)
        if source_path:
            rule_path = ex.path_key(source_path)
    return rule_path


def _index_path_fallbacks(buckets, rules):
    """Add only the weak file path fallback of the parsed rules among `rules`,
    the rules whose log type scope does not cover the log: a path means the
    same file in any log, while the rule's full match stays with its own log
    types. Conditional rules are left out (their conditions were written for
    their own log types), and so are alert rules, which fire on their own
    match alone."""
    for rule in rules:
        if (
            rule.match_type != ClassificationRule.MATCH_PARSED_ENTRY
            or rule.status not in VALID_STATUSES
            or rule.whole_log
            or rule.condition_key
            or _is_alert(rule)
        ):
            continue
        rule_path = _rule_path(rule)
        if rule_path:
            _add_filepath_match(buckets, rule, rule_path, True)


def _add_filepath_match(buckets, rule, rule_path, parsed_fallback):
    """Let `rule` match lines whose path key is `rule_path`."""
    buckets["__filepath_index"].setdefault(rule_path, []).append((rule, rule_path, parsed_fallback))


def _index_line_lookups(buckets):
    """Index the exact and substring rules of `buckets` for per-line matching:
    exact rules by their stripped text, substring rules in one literal re2 Set
    (rules it refuses, and all of them without re2, are tested one by one)."""
    exact_index = {}
    for rule in buckets[ClassificationRule.MATCH_EXACT]:
        exact_index.setdefault(rule.source_text.strip(), []).append(rule)
    buckets["__exact_index"] = exact_index

    substring_rules = [rule for rule in buckets[ClassificationRule.MATCH_SUBSTRING] if rule.source_text]
    regex_set, positions = regex_engine.build_set([rule.source_text for rule in substring_rules], literal=True)
    in_set = set(positions)
    # (place among the substring rules, rule): Set hits and the rest are put
    # back in list order, the order the plain loop gave them.
    buckets["__substring_set"] = regex_set
    buckets["__substring_set_rules"] = [(index, substring_rules[index]) for index in positions]
    buckets["__substring_rest"] = [
        (index, rule) for index, rule in enumerate(substring_rules) if index not in in_set
    ]


def _index_rules(buckets, rules, *, require_status=True, filepath_fallback=True):
    """Put `rules` into the matcher set `buckets`.

    `require_status` skips rules without a valid status (classification
    rules). Every rule with a file path also matches through it as a weak
    fallback (`__filepath_index`), except alert rules; without
    `filepath_fallback` only file path rules go there.
    """
    pending_regex_rules = []
    block_rules = []

    for rule in rules:
        if require_status and rule.status not in VALID_STATUSES:
            continue

        # Whole-log rules run once against the entire log (see analyze_log_text),
        # never per line. Route them into dedicated buckets and skip everything
        # below so they never land in the per-line matchers.
        if rule.whole_log:
            if rule.match_type == ClassificationRule.MATCH_SCRIPT:
                try:
                    buckets["__wholelog_script"].append(
                        (rule, script_matcher.compile_script(rule.source_text))
                    )
                except ValueError:
                    pass
            elif rule.match_type == ClassificationRule.MATCH_REGEX:
                # re2 first, like line rules and the whole-log preview: a whole-log
                # search runs over the entire log, where stdlib re can backtrack for minutes.
                compiled = regex_engine.compile(rule.source_text)
                if compiled is not None:
                    buckets["__wholelog_regex"].append((rule, compiled))
            continue

        rule_path = _rule_path(rule)
        path_fallback = filepath_fallback and not _is_alert(rule)

        if _is_block_rule(rule):
            # A parsed block rule still matches single lines through its stored
            # path, as the weak fallback every parsed rule has.
            if rule_path and path_fallback and rule.match_type == ClassificationRule.MATCH_PARSED_ENTRY:
                _add_filepath_match(buckets, rule, rule_path, True)
            block_rules.append((rule, rule_path))
            continue

        if rule_path and (path_fallback or rule.match_type == ClassificationRule.MATCH_FILEPATH):
            _add_filepath_match(
                buckets, rule, rule_path, rule.match_type == ClassificationRule.MATCH_PARSED_ENTRY,
            )

        if rule.match_type == ClassificationRule.MATCH_REGEX:
            pending_regex_rules.append(rule)
            continue

        if rule.match_type == ClassificationRule.MATCH_SCRIPT:
            try:
                code = script_matcher.compile_script(rule.source_text)
            except ValueError:
                # Skip rules that no longer compile (consistent with invalid regex).
                continue
            buckets[ClassificationRule.MATCH_SCRIPT].append((rule, code))
            continue

        if rule.match_type == ClassificationRule.MATCH_PARSED_ENTRY:
            buckets[ClassificationRule.MATCH_PARSED_ENTRY].append((rule, rule_frst_entry(rule)))
            continue

        buckets[rule.match_type].append(rule)

    _build_parsed_entry_index(buckets)
    _index_line_lookups(buckets)
    _build_regex_matchers(buckets, pending_regex_rules)
    buckets["__block"] = (
        _index_block_rules(block_rules, buckets["__parsed_filepath_exclusions"]) if block_rules else None
    )


def _is_alert(rule) -> bool:
    """An alert rule: it fires wherever it matches and takes no part in the
    verdict (fact rules have no status)."""
    return getattr(rule, "status", None) == ClassificationRule.STATUS_ALERT


def _is_block_rule(rule) -> bool:
    """A rule that tests whole blocks: match_unit "block", per-line matcher
    types only (whole-log and script rules always test lines)."""
    return (
        getattr(rule, "match_unit", ClassificationRule.MATCH_UNIT_LINE) == ClassificationRule.MATCH_UNIT_BLOCK
        and not rule.whole_log
        and rule.match_type != ClassificationRule.MATCH_SCRIPT
    )


def _index_block_rules(rules_with_paths, exclusions=frozenset()) -> dict:
    """The matcher set of the block rules: (rule, its normalized path) pairs,
    and the file path `exclusions` (is_excluded_path_rule).

    A block rule tests a block's text (log_layout.normalize_block_text: its
    lines stripped, joined by line breaks): exact rules the whole text, substring
    rules anywhere in it, regex rules with `^`/`$` per line (MULTILINE).
    Parsed rules match any entry of the block (a Spor block's own entry, or a
    line's FRST entry) and file path rules any path of its lines.
    """
    block = {
        "exact": {},
        "substring": [],
        "regex": [],
        "regex_set": None,
        "regex_set_rules": [],
        "parsed": {},
        "filepath": {},
        "exclusions": exclusions,
    }
    regex_rules = []
    for rule, rule_path in rules_with_paths:
        if rule.match_type == ClassificationRule.MATCH_EXACT:
            key = log_layout.normalize_block_text(rule.source_text)
            if key:
                block["exact"].setdefault(key, []).append(rule)
        elif rule.match_type == ClassificationRule.MATCH_SUBSTRING:
            if rule.source_text:
                block["substring"].append(rule)
        elif rule.match_type == ClassificationRule.MATCH_REGEX:
            regex_rules.append(rule)
        elif rule.match_type == ClassificationRule.MATCH_PARSED_ENTRY:
            block["parsed"].setdefault(rule_frst_entry(rule), []).append(rule)
        elif rule.match_type == ClassificationRule.MATCH_FILEPATH:
            if rule_path:
                block["filepath"].setdefault(rule_path, []).append(rule)
    if regex_rules:
        patterns = [_BLOCK_REGEX_FLAGS + rule.source_text for rule in regex_rules]
        regex_set, positions = regex_engine.build_set(patterns)
        in_set = set(positions)
        for index, rule in enumerate(regex_rules):
            if index not in in_set:
                try:
                    block["regex"].append((rule, re.compile(patterns[index])))
                except re.error:
                    pass
        if regex_set is not None:
            block["regex_set"] = regex_set
            block["regex_set_rules"] = [regex_rules[index] for index in positions]
    return block


# Block regexes see several lines: `^` and `$` stand for each line's start and end.
_BLOCK_REGEX_FLAGS = "(?m)"


def _build_parsed_entry_index(buckets):
    """Index parsed-entry rules by their FrstEntry so line matching is a dict
    lookup instead of a scan over every parsed rule.

    This is sound because ``FrstEntry.__hash__`` is consistent with its
    ``__eq__``: the only field ``__eq__`` compares conditionally is ``clsid``
    (skipped when either side's entry_type is system-specific), and ``__eq__``
    also requires both entry_types to be equal -- so "either is system-specific"
    and "both are" coincide, which is exactly the case ``__hash__`` folds away.

    Built from the list bucket rather than during the rule loop so the two can
    never drift, and so rules under one key keep their bucket order.
    """
    index = {}
    for rule, parsed_entry in buckets[ClassificationRule.MATCH_PARSED_ENTRY]:
        index.setdefault(parsed_entry, []).append(rule)
    buckets["__parsed_entry_index"] = index


REGEX_ADVERSARIAL_INPUTS = regex_bench.ADVERSARIAL_INPUTS
REGEX_SLOW_THRESHOLD_MS = regex_bench.SLOW_THRESHOLD_MS
REGEX_BENCH_RETRIES = regex_bench.RETRIES
REGEX_BENCH_RETRY_CEILING = regex_bench.RETRY_CEILING
_time_regex_search = regex_bench.time_search


def evaluate_regex_pattern(pattern: str, slow_threshold_ms: float = REGEX_SLOW_THRESHOLD_MS) -> dict:
    """Validate and benchmark a single regex pattern.

    Returns a dict with:
      - ``re2_ok``: True if google-re2 accepted the pattern (would land in the
        fast set in production).
      - ``re2_error``: error message if re2 rejected it (typically lookahead,
        lookbehind, or backreferences). None when re2_ok is True or re2 is
        unavailable.
      - ``stdlib_ok``: True if stdlib ``re.compile`` accepted the pattern.
      - ``stdlib_error``: error message if stdlib re rejected it. When this is
        non-None the rule cannot run at all.
      - ``worst_ms``: highest wall-clock time across the adversarial inputs
        (stdlib re), in milliseconds. Each input is re-timed when its first
        reading looks slow, so a scheduler hiccup does not get reported as a
        slow pattern -- see REGEX_BENCH_RETRIES.
      - ``worst_input``: label of the input that triggered ``worst_ms``.
      - ``is_slow``: True iff ``worst_ms`` exceeds ``slow_threshold_ms``.

    Bench inputs are short (~200 chars) so even a catastrophic pattern
    completes in seconds, not minutes. Safe to call from a request cycle.
    """
    result = {
        're2_ok': False,
        're2_error': None,
        'stdlib_ok': False,
        'stdlib_error': None,
        'worst_ms': 0.0,
        'worst_input': '',
        'is_slow': False,
    }

    result['re2_error'] = regex_engine.re2_error(pattern)
    result['re2_ok'] = result['re2_error'] is None

    try:
        compiled = re.compile(pattern)
        result['stdlib_ok'] = True
    except re.error as exc:
        result['stdlib_error'] = str(exc)
        return result

    threshold_s = slow_threshold_ms / 1000.0
    # The timer is looked up at call time so tests can patch it on this module.
    worst, worst_label, _total = regex_bench.worst_input(compiled, threshold_s, timer=_time_regex_search)
    result['worst_ms'] = worst * 1000.0
    result['worst_input'] = worst_label
    result['is_slow'] = worst >= threshold_s
    return result


def _build_regex_matchers(buckets, regex_rules):
    """Compile regex rules into a re2.Set for one-pass multi-pattern matching.

    Patterns rejected by re2 (backreferences, lookaround, syntax it doesn't support)
    fall back to stdlib re. If re2 is unavailable, all rules use stdlib re.
    """
    if not regex_rules:
        return

    fallback_bucket = buckets[ClassificationRule.MATCH_REGEX]
    patterns_by_rule_id = buckets.setdefault("__regex_by_rule_id", {})

    def _add_to_fallback(rule):
        try:
            compiled = re.compile(rule.source_text)
        except re.error:
            return
        fallback_bucket.append((rule, compiled))
        # Painting locates the match with the same engine that found it.
        patterns_by_rule_id[rule.pk] = compiled

    regex_set, positions = regex_engine.build_set([rule.source_text for rule in regex_rules])
    in_set = set(positions)
    for index, rule in enumerate(regex_rules):
        if index not in in_set:
            _add_to_fallback(rule)
    if regex_set is None:
        return

    buckets["__regex_set"] = regex_set
    buckets["__regex_set_rules"] = [regex_rules[index] for index in positions]


def _owner_suffix(rule) -> str:
    if rule.owner_id and getattr(rule.owner, "username", ""):
        return f" (by {rule.owner.username})"
    return ""


def _status_and_reason_from_matches(matches):
    statuses = []
    reasons = []
    for rule, reason in matches:
        statuses.append(rule.status)
        owner_suffix = _owner_suffix(rule)
        if rule.description:
            reasons.append(f"{rule.status}: {rule.description}{owner_suffix}")
        if reason:
            reasons.append(f"{rule.status}: {reason}{owner_suffix}")
    return _ordered_status_codes(statuses), _dedupe(reasons)


def _alert_reasons(alert_matches, alerts) -> list:
    """The reasons of a line's alert matches, their descriptions filled in
    with this line's values (`alerts`, aligned with the matches)."""
    reasons = []
    for (rule, reason, _matcher), alert in zip(alert_matches, alerts):
        owner_suffix = _owner_suffix(rule)
        if rule.description:
            reasons.append(f"{rule.status}: {alert.text}{owner_suffix}")
        if reason:
            reasons.append(f"{rule.status}: {reason}{owner_suffix}")
    return _dedupe(reasons)


_ONEMONTH_DATES_RE = re.compile(
    r"^(?:Found path already in\s+)?"
    r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}(?::\d{2})?) - "
    r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}(?::\d{2})?) - "
)
# Captures "YYYY-MM-DD" or "YYYY-MM-DD HH:MM(:SS)?" anywhere within a string.
# Used to strip the leading file size out of FRST's "[size date]" bracket format.
_DATE_NORMALIZE_RE = re.compile(r"(\d{4}-\d{2}-\d{2}(?: \d{2}:\d{2}(?::\d{2})?)?)")


def _extract_dates(line: str, parsed_entry) -> list[str]:
    if parsed_entry is None:
        return []
    if parsed_entry.entry_type == "onemonth":
        match = _ONEMONTH_DATES_RE.match(line)
        if match:
            t1, t2 = match.group(1), match.group(2)
            return [t1, t2] if t1 != t2 else [t1]
    if parsed_entry.date:
        match = _DATE_NORMALIZE_RE.search(parsed_entry.date)
        if match:
            return [match.group(1)]
    return []


def _build_line_result(
    line: str,
    status_codes: str,
    entry_type: str,
    reasons: list[str],
    matcher: str,
    alerts: list | None = None,
    dates: list[str] | None = None,
    parsed_entry=None,
    paint_base: dict | None = None,
    highlights: list[dict] | None = None,
    verdict_priority: int | None = None,
    fallback_only: bool = False,
    rule_ids: list[int] | None = None,
    line_path: str | None = None,
    verdict_colors_line: bool = False,
):
    dominant_status = _dominant_status(status_codes)
    components = {}
    if parsed_entry is not None:
        for key in ("clsid", "company", "arguments"):
            value = getattr(parsed_entry, key, "") or ""
            if value:
                components[key] = value
        # A process parent or .job path is stored normalized and lowercased, so
        # copy the line's own spelling. A .job name with a masked ID is not in
        # the line and is left out, like an unlocated filepath below.
        name = parsed_entry.name or ""
        if name:
            pos = ex.find_value_position(name, line, "filepath")
            if pos:
                components["name"] = line[pos[0]:pos[1]]
        path_start = ex.path_search_start(line)
        for key in ("filepath", "filename"):
            normalized = getattr(parsed_entry, key, "") or ""
            if not normalized:
                continue
            pos = ex.find_value_position(normalized, line, key, start=path_start)
            if pos:
                components[key] = line[pos[0]:pos[1]]
        if parsed_entry.entry_type == "installed_software":
            uninstall_key = ex.installed_software_uninstall_key(line)
            if uninstall_key:
                components["uninstall_key"], components["uninstall_key_path"] = uninstall_key
    # No extractor parses Defender exclusion lines, but the excluded path is
    # worth copying on its own.
    if "filepath" not in components:
        exclusion_path = ex.defender_exclusion_path(line)
        if exclusion_path:
            components["filepath"] = exclusion_path
    # The line's own path (Spor lines: also their sub-lines'), as written.
    if "filepath" not in components and line_path:
        pos = ex.find_value_position(line_path, line, "filepath", start=ex.path_search_start(line))
        if pos:
            components["filepath"] = line[pos[0]:pos[1]]
    return {
        "line": line,
        "status_codes": status_codes,
        "dominant_status": dominant_status,
        "status_label": STATUS_LABELS.get(dominant_status, "unknown"),
        # PRESENTATION ONLY -- the colour of the line text, which need not be the
        # verdict's (see _resolve_line_paint). Never derive a verdict/count from it.
        "css_class": STATUS_CSS_CLASS.get(paint_base["status"], "status-unknown") if paint_base else "status-unknown",
        "paint_base": paint_base,
        "highlights": highlights or [],
        "verdict_priority": verdict_priority,
        "fallback_only": fallback_only,
        # A rule of the verdict colours the whole line, even where an alert
        # rule's colour is on top of it.
        "verdict_colors_line": verdict_colors_line,
        "entry_type": entry_type,
        # The line's own FRST entry, whatever rule decided it: `entry_type`
        # names the deciding matcher instead (e.g. "substrings"). Tags that
        # match log lines check their entry types against this one.
        "parsed_entry_type": parsed_entry.entry_type if parsed_entry is not None else "",
        "reasons": reasons,
        "matcher": matcher,
        "matched": dominant_status != "?",
        "dates": dates or [],
        "components": components,
        "fixlist_replacement": ex.fixlist_replacement(line),
        # The rules that decided the verdict (the winning tier, shadowed rules
        # excluded) and the alert rules that matched, which are also listed
        # apart: they take no part in the verdict. Rule tags are attached from these when the analysis is
        # served, never stored with it - see attach_rule_tags().
        "rule_ids": rule_ids or [],
        "alert_rule_ids": [alert.rule_id for alert in alerts or []],
        "_alerts": alerts or [],
    }


def parsed_lines(log_text: str) -> list[dict]:
    """The lines of an FRST / Addition log as an analysis has them, but parsed
    only: no rules, so every line is unknown. For what needs just the entry types
    and components (account_advice) of a log with no stored analysis."""
    lines = []
    for item in log_layout.analyzed_lines(log_text):
        entry = ex.get_frst_entry(item.text)
        path = ex.extract_any_frst_path(item.text) if entry is None else None
        lines.append(_build_line_result(item.text, "?", "", [], "", parsed_entry=entry, line_path=path))
    return lines


def _is_filepath_fallback(rule, matcher: str) -> bool:
    """A match through the file path stored with a rule that is not itself a file
    path rule -- typically a parsed rule whose entry did not match the line shape."""
    return matcher == "filepath" and rule.match_type != ClassificationRule.MATCH_FILEPATH


def _all_matches_are_filepath_fallback(matches) -> bool:
    """True when a line's verdict rests only on filepath fallbacks. Such a line
    keeps its own parsed entry type, and the analyzer lets the user persist a
    full rule for it (`fallback_only`)."""
    if not matches:
        return False
    return all(_is_filepath_fallback(rule, matcher) for rule, _reason, matcher in matches)


def find_substring_ranges(line: str, needle: str) -> list[list[int]]:
    """Every non-overlapping occurrence of `needle` in `line`, as [start, end).

    Case-sensitive, mirroring the analyzer's `rule.source_text in line`.
    """
    ranges = []
    if not needle:
        return ranges
    idx = 0
    while idx < len(line):
        pos = line.find(needle, idx)
        if pos == -1:
            break
        ranges.append([pos, pos + len(needle)])
        idx = pos + len(needle)
    return ranges


_REGEX_NOT_COMPILED = object()


def _regex_match_ranges(line: str, rule, regex_patterns) -> list[list[int]]:
    """Every non-empty match of a regex rule in `line`, as [start, end).

    The re2 Set that finds regex matches only says which rules matched, not
    where, so the rule's own pattern searches again -- only on lines it already
    matched, and only while its paint can still show. Set rules get their own re2
    pattern on first use and keep it in `regex_patterns` (the bucket cache);
    rules re2 rejected are there already, compiled by stdlib re. Two threads
    racing on one rule just compile it twice. Empty matches (`^`, `\\b`,
    lookarounds) mark nothing, so a rule with only those returns [].
    """
    if regex_patterns is None:
        return []
    compiled = _rule_regex(rule, regex_patterns)
    if compiled is None:
        return []
    return regex_engine.match_ranges(compiled, line)


def _rule_regex(rule, regex_patterns, *, block=False):
    """A regex rule's compiled pattern from the bucket cache `regex_patterns`,
    compiled on first use; `block`: as block rules run it."""
    key = ("block", rule.pk) if block else rule.pk
    compiled = regex_patterns.get(key, _REGEX_NOT_COMPILED)
    if compiled is _REGEX_NOT_COMPILED:
        compiled = regex_engine.compile((_BLOCK_REGEX_FLAGS if block else "") + rule.source_text)
        regex_patterns[key] = compiled
    return compiled


# How a matching rule colours its line in the analyzer.
_PAINT_LINE = "line"  # the whole line
_PAINT_TEXT = "text"  # every occurrence of the rule's substring
_PAINT_PATH = "path"  # the line's file path
_PAINT_REGEX = "regex"  # every match of the rule's regex

_PATH_NOT_LOCATED = object()


def _paint_kind(rule, matcher: str) -> str:
    if _is_filepath_fallback(rule, matcher):
        # The rule only matched through its stored path, so only the path says
        # anything about this line -- whatever the rule's own colouring choice.
        return _PAINT_PATH
    if rule.color_whole_line:
        return _PAINT_LINE
    if matcher == "substring" and rule.match_type == ClassificationRule.MATCH_SUBSTRING:
        return _PAINT_TEXT
    if matcher == "regex" and rule.match_type == ClassificationRule.MATCH_REGEX:
        return _PAINT_REGEX
    if matcher == "filepath":
        return _PAINT_PATH
    return _PAINT_LINE


def _locate_line_path(line: str, path=None):
    """[start, end) of the line's file path (`path`, by default FRST's reading
    of the line), or None when there is none or it cannot be found in the
    line's own spelling."""
    path = path or ex.extract_any_frst_path(line)
    if not path:
        return None
    return ex.find_value_position(path, line, "filepath", start=ex.path_search_start(line))


def _uncovered_parts(covered: list, start: int, end: int) -> list:
    """The parts of [start, end) not in `covered` (sorted, disjoint intervals)."""
    parts = []
    cursor = start
    for covered_start, covered_end in covered:
        if covered_end <= cursor:
            continue
        if covered_start >= end:
            break
        if covered_start > cursor:
            parts.append((cursor, covered_start))
        cursor = covered_end
        if cursor >= end:
            break
    if cursor < end:
        parts.append((cursor, end))
    return parts


def _add_covered(covered: list, start: int, end: int) -> list:
    """`covered` with [start, end) merged in, still sorted and disjoint."""
    merged = []
    index = 0
    while index < len(covered) and covered[index][1] < start:
        merged.append(covered[index])
        index += 1
    while index < len(covered) and covered[index][0] <= end:
        start = min(start, covered[index][0])
        end = max(end, covered[index][1])
        index += 1
    merged.append((start, end))
    merged.extend(covered[index:])
    return merged


def _resolve_line_paint(line: str, matches_top_down, regex_patterns=None,
                        line_path=None) -> tuple[dict | None, list[dict]]:
    """How the analyzer colours a line: every matching rule paints it, lowest
    priority first, so the highest priority ends up on top.

    Each rule paints either the whole line or just its match (see _paint_kind),
    in its own status. The same result is computed top-down, which lets most of
    the work be skipped: a part of the line, once painted, cannot change any more,
    so only still-uncovered parts are filled, and the first whole-line paint
    finishes the line -- everything below it is hidden. Ties at one priority put
    the stronger status on top, the same order that decides the verdict.

    `matches_top_down` must be sorted strongest first (_match_precedence_sort_key).
    Returns the base colour of the line text as {status, priority} (None when no
    whole-line paint shows) and the visible partial paints on top of it as sorted,
    non-overlapping {start, end, status, priority} spans. The priorities let the
    analyzer page place a pending rule's paint correctly.

    `regex_patterns` is the buckets' "__regex_by_rule_id" cache, which locates
    regex matches (see _regex_match_ranges); without it regex rules paint the
    whole line.
    """
    line_length = len(line)
    covered = []
    spans = []
    path_range = _PATH_NOT_LOCATED
    base = None

    for rule, _reason, matcher in matches_top_down:
        kind = _paint_kind(rule, matcher)
        priority = _effective_match_priority(rule, matcher)
        if kind == _PAINT_TEXT:
            ranges = find_substring_ranges(line, rule.source_text)
        elif kind == _PAINT_REGEX:
            ranges = _regex_match_ranges(line, rule, regex_patterns)
            if not ranges:
                # Only empty matches (or no pattern): nothing to point at, so
                # the rule colours its line as before.
                kind = _PAINT_LINE
        elif kind == _PAINT_PATH:
            if path_range is _PATH_NOT_LOCATED:
                path_range = _locate_line_path(line, line_path)
            if path_range is not None:
                ranges = [path_range]
            elif _is_filepath_fallback(rule, matcher):
                # Nothing to point at, and a fallback is too weak a match to
                # colour the whole line.
                continue
            else:
                kind = _PAINT_LINE
        if kind == _PAINT_LINE:
            base = {"status": rule.status, "priority": priority}
            break

        for start, end in ranges:
            for part_start, part_end in _uncovered_parts(covered, start, end):
                spans.append((part_start, part_end, rule.status, priority))
            covered = _add_covered(covered, start, end)
        if len(covered) == 1 and covered[0][0] <= 0 and covered[0][1] >= line_length:
            break  # every character is painted; nothing below can show

    highlights = []
    for start, end, status, priority in sorted(spans):
        previous = highlights[-1] if highlights else None
        if (previous and previous["end"] == start
                and previous["status"] == status and previous["priority"] == priority):
            previous["end"] = end
        else:
            highlights.append({"start": start, "end": end, "status": status, "priority": priority})
    return base, highlights


_MATCHER_ENTRY_TYPE_LABELS = {
    "exact": "exactmatch",
    "filepath": "filepath",
    "substring": "substrings",
    "regex": "regex",
    "block": "block",
}
_MATCHER_PREFERENCE = ("parsed_entry", "block", "exact", "filepath", "substring", "regex")


def _is_parsed_match(rule, matcher) -> bool:
    """A match of a parsed rule through its entry: on a line, or on its block."""
    return matcher == "parsed_entry" or (
        matcher == "block" and rule.match_type == ClassificationRule.MATCH_PARSED_ENTRY
    )


def _entry_type_for_winning_group(top_matches, parsed_entry):
    matchers = {m[2] for m in top_matches}
    if any(_is_parsed_match(rule, matcher) for rule, _reason, matcher in top_matches):
        for rule, _reason, matcher in top_matches:
            if _is_parsed_match(rule, matcher) and rule.entry_type:
                return rule.entry_type
        return "parsed"
    for matcher in _MATCHER_PREFERENCE:
        if matcher in matchers and matcher in _MATCHER_ENTRY_TYPE_LABELS:
            return _MATCHER_ENTRY_TYPE_LABELS[matcher]
    return parsed_entry.entry_type if parsed_entry else ""


class LineFeatures(NamedTuple):
    """What the matchers read from a line besides its text, parsed once so
    several matcher sets can share it."""
    parsed_entries: tuple  # every FrstEntry an extractor reads, in extractor order
    filepath: str | None   # extract_any_frst_path; in Spor logs the line's Spor path first
    # Spor logs: the entry of the line's block (spor_extractors), on each of
    # its lines. Block rules match it; it gives every line of the block its
    # parsed type (only_entry_types, tags).
    block_entries: tuple = ()
    # Spor logs: the path is the program of a task, service, Run entry or
    # Startup item that runs with arguments (spor_extractors.argument_lines), see _is_excluded_path_rule.
    with_arguments: bool = False

    @property
    def parsed_entry(self):
        """The first entry (ex.get_frst_entry)."""
        return self.parsed_entries[0] if self.parsed_entries else None

    @property
    def block_entry(self):
        return self.block_entries[0] if self.block_entries else None

    @property
    def entry_types(self) -> set:
        """The parsed types of the line: its own FRST entries' and its block's."""
        return {entry.entry_type for entry in self.parsed_entries + self.block_entries}


def line_features(line: str, *, spor: bool = False, block_entries: tuple = (), spor_path=None,
                  sub_line=None, with_arguments=None) -> LineFeatures:
    """The features of `line`. In a Spor log (`spor`) its path is its Spor
    path (`spor_path`, else spor_extractors.line_path; `sub_line` says
    whether it is an indented line of its block, None: guessed), with FRST's
    reading as a fallback, `block_entries` are its block's entries and
    `with_arguments` is its LineFeatures field (None: read from the line)."""
    frst_path = ex.extract_any_frst_path(line)
    if spor:
        if spor_path is None:
            spor_path = spor_extractors.line_path(line, sub_line=sub_line)
        if with_arguments is None:
            with_arguments = spor_extractors.argument_lines([line])[0]
        return LineFeatures(
            tuple(ex.iter_frst_entries(line)), spor_path or frst_path, tuple(block_entries), with_arguments,
        )
    return LineFeatures(tuple(ex.iter_frst_entries(line)), frst_path)


class BlockFeatures(NamedTuple):
    """What block rules read from a block (log_layout): built once per block."""
    text: str            # normalize_block_text: the stripped lines joined by "\n"
    entries: tuple       # the block's Spor entry, then the FRST entries of its lines
    paths: frozenset     # ex.path_key of every line's path
    entry_types: frozenset
    label: str           # "L4" or "L4-L6", for match reasons
    argument_paths: frozenset = frozenset()   # those of `paths` only lines `with_arguments` name


def block_features(texts, features, line_nos=None) -> BlockFeatures:
    """The BlockFeatures of a block: the stripped `texts` of its lines and
    their LineFeatures (block entries taken from the first)."""
    entries = list(features[0].block_entries) if features else []
    for feature in features:
        entries.extend(feature.parsed_entries)
    paths = frozenset(ex.path_key(feature.filepath) for feature in features if feature.filepath)
    argument_paths = paths - {
        ex.path_key(feature.filepath) for feature in features if feature.filepath and not feature.with_arguments
    }
    if line_nos:
        first, last = line_nos[0], line_nos[-1]
        label = f"L{first}" if first == last else f"L{first}-L{last}"
    else:
        label = ""
    return BlockFeatures(
        "\n".join(texts), tuple(entries), paths, frozenset(entry.entry_type for entry in entries), label,
        argument_paths,
    )


# Statuses of file path rules the exclusion list (ParsedFilepathExclusion)
# keeps off the persistence entries of Spor logs that run with arguments.
_EXCLUDED_PATH_RULE_STATUSES = frozenset({ClassificationRule.STATUS_CLEAN, ClassificationRule.STATUS_INFO})


def is_excluded_path_rule(status, path_key, exclusions=None) -> bool:
    """Whether a file path rule of `status` for `path_key` must not match a
    persistence entry with arguments (LineFeatures.with_arguments): the path is
    on the exclusion list (an interpreter: node.exe being clean says nothing
    about the script it runs). Malware, PUP, warning, ... rules still match.
    `exclusions` are read from the database when not given."""
    if status not in _EXCLUDED_PATH_RULE_STATUSES or not path_key:
        return False
    return path_key in (_load_parsed_filepath_exclusions() if exclusions is None else exclusions)


def _flat_block_matches(block: BlockFeatures, block_buckets, exclude_rule_id=None) -> list[tuple]:
    """Every (rule, reason, "block") of the block rules `block_buckets` on
    `block`, one per rule, restricted to parsed types like line rules."""
    if not block_buckets:
        return []
    where = f" in its block ({block.label})" if block.label else " in its block"
    off_statuses = block_buckets.get("__off_statuses") or ()
    found = []
    seen = set()

    def add(rule, reason):
        if rule.pk in seen or rule.pk == exclude_rule_id:
            return
        if not entry_types_allow(getattr(rule, "only_entry_types", None), block.entry_types):
            return
        seen.add(rule.pk)
        if rule.status not in off_statuses:
            found.append((rule, reason + where, "block"))

    for rule in block_buckets["exact"].get(block.text, ()):
        add(rule, "found exact match")
    for entry in block.entries:
        for rule in block_buckets["parsed"].get(entry, ()):
            add(rule, f"matched {entry.entry_type or 'parsed'} entry")
    for path in block.paths:
        for rule in block_buckets["filepath"].get(path, ()):
            if path in block.argument_paths and is_excluded_path_rule(rule.status, path, block_buckets["exclusions"]):
                continue
            add(rule, "found matching normalized path")
    for rule in block_buckets["substring"]:
        if rule.source_text in block.text:
            add(rule, f'found substring "{rule.source_text}"')
    regex_set = block_buckets["regex_set"]
    if regex_set is not None:
        set_rules = block_buckets["regex_set_rules"]
        for idx in regex_engine.set_match(regex_set, block.text):
            rule = set_rules[idx]
            add(rule, f'found regex match for "{rule.source_text}"')
    for rule, compiled in block_buckets["regex"]:
        if compiled.search(block.text):
            add(rule, f'found regex match for "{rule.source_text}"')
    return found


def _analyze_single_line(line: str, buckets, features: LineFeatures | None = None):
    if features is None:
        features = line_features(line)
    return _line_result(line, features, buckets, _flat_matches(line, buckets, features))


def _split_alerts(flat: list[tuple]) -> tuple[list, list]:
    """(matches that compete for the verdict, alert matches) of a line. Alert
    rules fire whatever else matches; their priority only orders the colouring."""
    alerts = [match for match in flat if _is_alert(match[0])]
    if not alerts:
        return flat, alerts
    alerts.sort(key=_match_precedence_sort_key)
    return [match for match in flat if not _is_alert(match[0])], alerts


def _line_alert(rule, matcher, line, features, buckets, block_text=None) -> _Alert:
    """The _Alert of an alert rule that matched `line`, or (a block rule) its
    block `block_text`."""
    block = matcher == "block"
    text = block_text if block and block_text is not None else line

    def path_in(candidate):
        path = _rule_path(rule) if block else features.filepath
        position = _locate_line_path(candidate, path) if path else None
        if position is not None:
            return candidate[position[0]:position[1]]
        return None if block else path

    def collect(wanted):
        compiled = groups = None
        if rule.match_type == ClassificationRule.MATCH_REGEX:
            compiled = _rule_regex(rule, buckets.get("__regex_by_rule_id", {}), block=block)
        elif rule.match_type == ClassificationRule.MATCH_SCRIPT:
            groups = _script_groups(rule, line, features=features)
        return alert_text.collect(
            wanted, rule.match_type, text,
            source_text=rule.source_text, compiled=compiled, groups=groups, path_in=path_in,
        )

    return _alert_of(rule, collect)


def _deciding_rule_ids(effective_matches) -> list:
    """The rules that decide a line's verdict: the effective matches whose
    status is the verdict. Only they carry their tags into the analysis (a P
    rule beside the B rule that decides the line adds none)."""
    if not effective_matches:
        return []
    verdict = _dominant_status(_ordered_status_codes(rule.status for rule, _reason, _matcher in effective_matches))
    return list(dict.fromkeys(
        rule.pk for rule, _reason, _matcher in effective_matches if rule.status == verdict
    ))


def _line_result(line, features, buckets, flat, block_text=None):
    """The analysis entry of a line from all its matches; `block_text` is the
    text of its block, for block rules."""
    verdict_matches, alert_matches = _split_alerts(flat)
    effective_matches, shadowed_matches, matcher_label, top_priority = _split_by_priority(verdict_matches)
    alerts = [
        _line_alert(rule, matcher, line, features, buckets, block_text)
        for rule, _reason, matcher in alert_matches
    ]
    parsed_entry = features.parsed_entry or features.block_entry
    dates = _extract_dates(line, parsed_entry)

    # The colouring comes from every match, alerts included. Both lists are
    # sorted strongest first and every effective match outranks every shadowed
    # one, so together they are already in top-down paint order.
    regex_patterns = buckets.get("__regex_by_rule_id")
    matches = effective_matches + shadowed_matches
    paint_base, highlights = _resolve_line_paint(line, matches, regex_patterns, features.filepath)
    verdict_base = paint_base
    painting_alerts = [match for match in alert_matches if match[0].color_match]
    if painting_alerts:
        paint_base, highlights = _resolve_line_paint(
            line, sorted(matches + painting_alerts, key=_match_precedence_sort_key),
            regex_patterns, features.filepath,
        )

    if not effective_matches:
        unknown_entry_type = parsed_entry.entry_type if parsed_entry else ""
        return _build_line_result(
            line, "?", unknown_entry_type, _alert_reasons(alert_matches, alerts), "unknown", alerts,
            dates=dates, parsed_entry=parsed_entry, line_path=features.filepath,
            paint_base=paint_base, highlights=highlights,
            rule_ids=[alert.rule_id for alert in alerts],
        )

    # The verdict comes from the winning priority tier alone.
    status_codes, reasons = _status_and_reason_from_matches(
        [(rule, reason) for rule, reason, _matcher in effective_matches]
    )
    fallback_only = _all_matches_are_filepath_fallback(effective_matches)
    if fallback_only:
        # The rules' own entries did not match the line shape, so it keeps its own.
        entry_type = parsed_entry.entry_type if parsed_entry else ""
    else:
        entry_type = _entry_type_for_winning_group(effective_matches, parsed_entry)

    return _build_line_result(
        line,
        status_codes,
        entry_type,
        _dedupe(reasons + _alert_reasons(alert_matches, alerts)),
        matcher_label,
        alerts,
        dates=dates,
        parsed_entry=parsed_entry,
        paint_base=paint_base,
        highlights=highlights,
        verdict_priority=top_priority,
        fallback_only=fallback_only,
        rule_ids=_deciding_rule_ids(effective_matches) + [alert.rule_id for alert in alerts],
        line_path=features.filepath,
        verdict_colors_line=(
            verdict_base is not None and verdict_base["status"] == _dominant_status(status_codes)
        ),
    )


def _collect_match_groups_for_line(line: str, buckets, features: LineFeatures | None = None) -> dict[str, list[tuple]]:
    if features is None:
        features = line_features(line)
    groups = {
        "exact": [],
        "parsed_entry": [],
        "filepath": [],
        "substring": [],
        "script": [],
        "regex": [],
    }

    for rule in buckets["__exact_index"].get(line.strip(), ()):
        groups["exact"].append((rule, "found exact match", "exact"))

    parsed_entries = features.parsed_entries

    if parsed_entries:
        parsed_entry_index = buckets["__parsed_entry_index"]
        seen_rule_ids = set()
        for entry in parsed_entries:
            for rule in parsed_entry_index.get(entry, ()):
                if rule.id not in seen_rule_ids:
                    seen_rule_ids.add(rule.id)
                    groups["parsed_entry"].append(
                        (rule, f"matched {entry.entry_type or 'parsed'} entry", "parsed_entry")
                    )

    filepath = features.filepath
    if filepath:
        normalized = ex.path_key(filepath)
        exclusions = buckets["__parsed_filepath_exclusions"]
        for rule, rule_path, parsed_fallback in buckets["__filepath_index"].get(normalized, ()):
            if parsed_fallback and rule_path in exclusions:
                continue
            if features.with_arguments and is_excluded_path_rule(getattr(rule, "status", None), rule_path, exclusions):
                continue
            groups["filepath"].append((rule, "found matching normalized path", "filepath"))

    substring_hits = [(index, rule) for index, rule in buckets["__substring_rest"] if rule.source_text in line]
    substring_set = buckets["__substring_set"]
    if substring_set is not None:
        set_rules = buckets["__substring_set_rules"]
        substring_hits.extend(set_rules[idx] for idx in regex_engine.set_match(substring_set, line))
        substring_hits.sort(key=lambda hit: hit[0])
    for _index, rule in substring_hits:
        groups["substring"].append((rule, f'found substring "{rule.source_text}"', "substring"))

    for rule, code in buckets[ClassificationRule.MATCH_SCRIPT]:
        matched, _error = script_matcher.run_script(code, line, features=features)
        if matched:
            groups["script"].append((rule, "matched script", "script"))

    regex_set = buckets.get("__regex_set")
    if regex_set is not None:
        set_rules = buckets["__regex_set_rules"]
        for idx in regex_engine.set_match(regex_set, line):
            rule = set_rules[idx]
            groups["regex"].append((rule, f'found regex match for "{rule.source_text}"', "regex"))

    for rule, compiled_regex in buckets[ClassificationRule.MATCH_REGEX]:
        if compiled_regex.search(line):
            groups["regex"].append((rule, f'found regex match for "{rule.source_text}"', "regex"))

    return groups


_MATCH_TYPE_TO_PRIMARY_MATCHER = {
    ClassificationRule.MATCH_EXACT: "exact",
    ClassificationRule.MATCH_PARSED_ENTRY: "parsed_entry",
    ClassificationRule.MATCH_FILEPATH: "filepath",
    ClassificationRule.MATCH_SUBSTRING: "substring",
    ClassificationRule.MATCH_SCRIPT: "script",
    ClassificationRule.MATCH_REGEX: "regex",
}

_FILEPATH_FALLBACK_EFFECTIVE_PRIORITY = 1


def _matcher_preference(rule, matcher: str) -> int:
    """Lower is preferred. Parsed entry beats everything; otherwise the rule's
    own match_type (for a block rule: its block match) wins."""
    if matcher == "parsed_entry":
        return 0
    if matcher == "block" or matcher == _MATCH_TYPE_TO_PRIMARY_MATCHER.get(rule.match_type):
        return 1
    return 2


def _effective_match_priority(rule, matcher: str) -> int:
    """Effective priority for a specific match instance.

    Filepath fallback matches for non-filepath rules are intentionally weak so
    they cannot dominate true primary matches from other rules.
    """
    if matcher == "filepath" and rule.match_type != ClassificationRule.MATCH_FILEPATH:
        return _FILEPATH_FALLBACK_EFFECTIVE_PRIORITY
    return rule.priority


def _dedupe_matches_by_rule(matches):
    by_rule_id = {}
    for entry in matches:
        rule, _reason, matcher = entry
        existing = by_rule_id.get(rule.id)
        if existing is None or _matcher_preference(rule, matcher) < _matcher_preference(rule, existing[2]):
            by_rule_id[rule.id] = entry
    return list(by_rule_id.values())


def _match_precedence_sort_key(entry):
    """Sort key for match tuples: stronger precedence first.

    Order: effective priority desc, status precedence asc (B before P before
    C...), rule.id asc as a stable tiebreaker.
    """
    rule, _reason, matcher = entry
    status_rank = precedence_rank(rule.status)
    return (-_effective_match_priority(rule, matcher), status_rank, rule.id)


def _flat_matches(line: str, buckets, features: LineFeatures | None = None, exclude_rule_id=None) -> list[tuple]:
    """Every (rule, reason, matcher) of the matcher set `buckets` on `line`,
    one per rule. A rule restricted to parsed entry types (only_entry_types)
    counts only where one of the line's parsed entries has such a type."""
    if features is None:
        features = line_features(line)
    groups = _collect_match_groups_for_line(line, buckets, features)
    flat = _dedupe_matches_by_rule(m for matches in groups.values() for m in matches)

    if any(getattr(match[0], "only_entry_types", None) for match in flat):
        line_types = features.entry_types
        flat = [m for m in flat if entry_types_allow(getattr(m[0], "only_entry_types", None), line_types)]

    # Rules of statuses the viewer turned off (_without_statuses): the next
    # lower priority decides then.
    off_statuses = buckets.get("__off_statuses")
    if off_statuses:
        flat = [m for m in flat if m[0].status not in off_statuses]

    # Dropped before the priority split rather than filtered out of the result, so
    # the effective/shadowed groups are what they would be without this rule at all.
    # Used by the rule editor's preview: a rule must not shadow its own edit.
    if exclude_rule_id is not None:
        flat = [m for m in flat if m[0].id != exclude_rule_id]
    return flat


def entry_types_allow(only_entry_types, line_types) -> bool:
    """Whether a rule restricted to `only_entry_types` (empty: none) may match
    a line whose parsed entries have the types `line_types`."""
    return not only_entry_types or not line_types.isdisjoint(only_entry_types)


def _split_by_priority(flat: list[tuple]):
    """(effective, shadowed, matcher label, top priority) of a line's matches
    without the alerts (_split_alerts): the highest priority decides,
    everything below it is shadowed."""
    if not flat:
        return [], [], "unknown", None

    top_priority = max(_effective_match_priority(rule, matcher) for rule, _reason, matcher in flat)
    effective_matches = sorted(
        (m for m in flat if _effective_match_priority(m[0], m[2]) == top_priority),
        key=_match_precedence_sort_key,
    )
    shadowed_matches = sorted(
        (m for m in flat if _effective_match_priority(m[0], m[2]) < top_priority),
        key=_match_precedence_sort_key,
    )

    matchers = sorted({m[2] for m in effective_matches})
    effective_matcher = matchers[0] if len(matchers) == 1 else f"priority:{top_priority}"

    return effective_matches, shadowed_matches, effective_matcher, top_priority


def _serialize_rule_matches(matches: list[tuple]) -> tuple[list[dict], list[str]]:
    reasons = []
    serialized_matches = []

    for rule, reason, matcher in matches:
        reason_value = reason or ""
        owner_suffix = _owner_suffix(rule)
        if reason_value:
            reasons.append(f"{rule.status}: {reason_value}{owner_suffix}")
        if rule.description:
            reasons.append(f"{rule.status}: {rule.description}{owner_suffix}")

        serialized_matches.append(
            {
                "id": rule.id,
                "status": rule.status,
                "match_type": rule.match_type,
                "priority": rule.priority,
                "source_text": rule.source_text,
                "description": rule.description,
                "source_name": rule.source_name,
                "is_enabled": rule.is_enabled,
                "match_unit": getattr(rule, "match_unit", ClassificationRule.MATCH_UNIT_LINE),
                **{field: getattr(rule, field) for field in REPARSE_FIELDS},
                "matcher": matcher,
                "reason": reason_value,
                "owner_username": rule.owner.username if rule.owner_id else "",
            }
        )

    return serialized_matches, reasons


def fact_rule_ids_matching_line(line: str, rule_set_key: str = SHARED_RULE_SET_KEY) -> list:
    """The fact rules of a rule set that match `line` (rules page line search)."""
    line_value = (line or "").strip()
    fact_buckets = _get_cached_rule_buckets(rule_set_key).get("__facts") if line_value else None
    if fact_buckets is None:
        return []
    return [rule.pk for rule, _reason, _matcher in _flat_matches(line_value, fact_buckets)]


def single_block_inputs(line: str, log_type=None, block_lines=None, *, read_entry: bool = True):
    """`(features of line, BlockFeatures of its block)` for one line seen on
    its own (inspector, review, rule tests): its block is `block_lines` (the
    stripped lines of the block it is in, itself among them), else the line
    alone. In a Spor log the lines' Spor paths are read as analyze_log_text
    reads them, and so is the block's entry when `block_lines` are given and
    `read_entry`: only then is the block one the analysis read an entry from
    (Spor 0.7.0+; the analyzer page says so with `block_entry`)."""
    spor = rule_scope_log_type(log_type) == LOG_TYPE_SPOR
    unmark = strip_aggr_mark if spor else (lambda text: text)
    line_value = unmark((line or "").strip())
    texts = [unmark(text.strip()) for text in (block_lines or ()) if text and text.strip()]
    if line_value not in texts:
        texts = [line_value]
    position = texts.index(line_value)
    block_entries = ()
    if spor and block_lines and read_entry:
        entry = spor_extractors.parse_block(texts)
        block_entries = (entry,) if entry is not None else ()
    with_arguments = spor_extractors.argument_lines(texts) if spor else ()
    features = [
        line_features(
            text, spor=True, sub_line=number > 0, with_arguments=with_arguments[number],
            block_entries=block_entries if spor_extractors.is_entry_line(text, sub_line=number > 0) else (),
        ) if spor
        else line_features(text)
        for number, text in enumerate(texts)
    ]
    return features[position], block_features(texts, features)


def inspect_line_matches(
    line: str,
    buckets=None,
    rule_set_key: str = SHARED_RULE_SET_KEY,
    exclude_rule_id=None,
    log_type: str | None = None,
    block_lines=None,
    block_entry: bool = True,
) -> dict:
    """The matches of the rules of a rule set on `line`. Block rules test
    the line's block: `block_lines` (the stripped lines of its block), else
    the line alone. Without `block_entry` no Spor entry is read from the
    block (one the analysis read none from, e.g. of a Spor log before 0.7.0)."""
    line_value = (line or "").strip()
    if rule_scope_log_type(log_type) == LOG_TYPE_SPOR:
        line_value = strip_aggr_mark(line_value)
    if not line_value:
        return {
            "line": "",
            "status_codes": "?",
            "dominant_status": "?",
            "reasons": [],
            "matches": [],
            "shadowed_matches": [],
            "alert_matches": [],
        }

    active_buckets = buckets or _get_cached_rule_buckets(rule_set_key, log_type)
    features, block = single_block_inputs(line_value, log_type, block_lines, read_entry=block_entry)

    def matches_of(matcher_set):
        flat = _flat_matches(line_value, matcher_set, features, exclude_rule_id)
        hits = _flat_block_matches(block, matcher_set.get("__block"), exclude_rule_id)
        return _dedupe_matches_by_rule(flat + hits) if hits else flat

    verdict_matches, alert_matches = _split_alerts(matches_of(active_buckets))
    (
        effective_matches,
        shadowed_matches,
        effective_matcher,
        effective_priority,
    ) = _split_by_priority(verdict_matches)

    statuses = [rule.status for rule, _, _ in effective_matches]
    status_codes = _ordered_status_codes(statuses)
    dominant_status = _dominant_status(status_codes)
    serialized_matches, reasons = _serialize_rule_matches(effective_matches)
    serialized_shadowed_matches, _ = _serialize_rule_matches(shadowed_matches)

    result = {
        "line": line_value,
        "status_codes": status_codes,
        "dominant_status": dominant_status,
        "effective_matcher": effective_matcher,
        "effective_priority": effective_priority,
        "reasons": _dedupe(reasons),
        "matches": serialized_matches,
        "shadowed_matches": serialized_shadowed_matches,
        "alert_matches": [],
    }
    # Alert rules that match: they fire whatever decides the line.
    if alert_matches:
        result["alert_matches"], _ = _serialize_rule_matches(alert_matches)
        for item, (rule, _reason, matcher) in zip(result["alert_matches"], alert_matches):
            item["alert_text"] = _line_alert(rule, matcher, line_value, features, active_buckets, block.text).text
    # Rules with conditions that match the line too. Whether their conditions
    # hold depends on the rest of the log, which a single line does not have,
    # so they are listed apart, unchecked, and never change the verdict above.
    conditional = active_buckets.get("__conditional") if isinstance(active_buckets, dict) else None
    if conditional is not None:
        conditional_matches = matches_of(conditional)
        if conditional_matches:
            serialized, _ = _serialize_rule_matches(sorted(conditional_matches, key=_match_precedence_sort_key))
            conditions = active_buckets.get("__rule_conditions") or {}
            for item in serialized:
                item["conditions"] = [
                    {
                        "fact": condition.fact_name, "require": condition.require, "scope": condition.scope,
                        "is_tag": condition.tag_id is not None,
                    }
                    for condition in conditions.get(item["id"], ())
                ]
                item["conditions_checked"] = False
            result["conditional_matches"] = serialized
    return result


class _LazyFeatures:
    """The LineFeatures of every analyzed line, each read when first asked
    for: a scan that looks at a few lines only (a block rule's text, a
    deadline) never parses the rest."""

    def __init__(self, compute, count):
        self._compute = compute
        self._items = [None] * count

    def __len__(self):
        return len(self._items)

    def __getitem__(self, index):
        found = self._items[index]
        if found is None:
            found = self._items[index] = self._compute(index)
        return found


class LogInputs:
    """What the matchers read from a whole log, worked out once: its analyzed
    lines, their layout (when anything needs it), every line's features
    (read when first needed) and, for the block rules of a matcher set, their
    matches per block.

    In a Spor log every line has its Spor path and the entry of its block
    (spor_extractors); elsewhere lines are read as before.
    """

    def __init__(self, raw_text, log_type, buckets):
        self.walked = log_layout.analyzed_lines(raw_text)
        self.spor = rule_scope_log_type(log_type) == LOG_TYPE_SPOR
        # What rules match and features are read from: in a Spor log the line
        # without the aggressive-whitelist mark (spor_log.AGGR_MARK); the
        # payload keeps the line as the log has it.
        self.texts = [strip_aggr_mark(item.text) if self.spor else item.text for item in self.walked]
        conditional = buckets.get("__conditional")
        needs_blocks = buckets.get("__block") is not None or (
            conditional is not None and conditional.get("__block") is not None
        )
        self.structure = None
        if self.spor or needs_blocks or buckets.get("__conditions_need_layout"):
            self.structure = log_layout.layout(raw_text, log_type)
        self.members = log_layout.block_members(self.structure) if self.structure is not None else {}
        spor_lines = spor_extractors.analyze_lines(self.walked, self.structure) if self.spor else None

        def compute(index):
            text = self.texts[index]
            if spor_lines is None:
                return line_features(text)
            # Only the lines of a block's entry carry it: a sub-line naming
            # another file ("module:", "file:") is an item of its own.
            block = self.structure.block_of[index]
            entries = spor_lines.entries_by_block.get(block, ()) if spor_lines.in_entry[index] else ()
            return line_features(
                text, spor=True, block_entries=entries, spor_path=spor_lines.path_by_index[index],
                with_arguments=spor_lines.with_arguments[index],
            )

        self.features = _LazyFeatures(compute, len(self.walked))
        self.block_entry_of = spor_lines.entries_by_block if spor_lines is not None else {}
        self._blocks = {}            # block id -> BlockFeatures
        self._block_hits = {}        # (id(block buckets), block id) -> matches

    def block_of(self, index):
        return self.structure.block_of[index] if self.structure is not None else index

    def _block(self, block):
        found = self._blocks.get(block)
        if found is None:
            indexes = self.members[block]
            found = block_features(
                [self.texts[index] for index in indexes],
                [self.features[index] for index in indexes],
                [self.walked[index].line_no for index in indexes],
            )
            self._blocks[block] = found
        return found

    def block_text_at(self, index):
        """(BlockFeatures with the block's text alone, analyzed-line indexes)
        of the block line `index` is in: enough for exact, substring and
        regex block rules, without reading any line's features."""
        indexes = self.members[self.structure.block_of[index]] if self.structure is not None else [index]
        text = "\n".join(self.texts[member] for member in indexes)
        return BlockFeatures(text, (), frozenset(), frozenset(), ""), indexes

    def block_entry_at(self, index):
        """(BlockFeatures with the block's text and its Spor entry alone,
        analyzed-line indexes): enough for Spor parsed block rules."""
        text_block, indexes = self.block_text_at(index)
        entries = self.block_entry_of.get(self.block_of(index), ()) if self.structure is not None else ()
        types = frozenset(entry.entry_type for entry in entries)
        return text_block._replace(entries=tuple(entries), entry_types=types), indexes

    def block_at(self, index):
        """(BlockFeatures, analyzed-line indexes) of the block line `index` is
        in; without a layout, the line on its own."""
        if self.structure is None:
            item = self.walked[index]
            return block_features([self.texts[index]], [self.features[index]], [item.line_no]), [index]
        block = self.structure.block_of[index]
        return self._block(block), self.members[block]

    def block_matches(self, index, buckets) -> list:
        """The matches of the block rules of `buckets` on the block of line `index`."""
        block_buckets = buckets.get("__block")
        if block_buckets is None or self.structure is None:
            return []
        block = self.structure.block_of[index]
        key = (id(block_buckets), block)
        hits = self._block_hits.get(key)
        if hits is None:
            hits = _flat_block_matches(self._block(block), block_buckets)
            self._block_hits[key] = hits
        return hits

    def line_matches(self, index, line, buckets) -> list:
        """Every match of the matcher set `buckets` on line `index`: its line
        rules' and its block's block rules', one per rule."""
        flat = _flat_matches(line, buckets, self.features[index])
        hits = self.block_matches(index, buckets)
        return _dedupe_matches_by_rule(flat + hits) if hits else flat

    def matched_block_text(self, index, matches):
        """The text of line `index`'s block when a block rule is among its
        `matches`, else None."""
        if self.structure is None or not any(matcher == "block" for _rule, _reason, matcher in matches):
            return None
        return self._block(self.structure.block_of[index]).text

    def mark_blocks(self, analyzed_lines):
        """Add where each line's block starts (lines of blocks of several
        lines) and the block's parsed type (Spor) to the payload entries."""
        if self.structure is None:
            return
        for block, indexes in self.members.items():
            entries = self.block_entry_of.get(block)
            if len(indexes) < 2 and not entries:
                continue
            for index in indexes:
                if len(indexes) > 1:
                    analyzed_lines[index]["block_start"] = indexes[0]
                # The lines the entry is read from (LineFeatures.block_entries).
                if entries and self.features[index].block_entries:
                    analyzed_lines[index]["block_entry_type"] = entries[0].entry_type


def log_inputs(raw_text, log_type, buckets) -> LogInputs:
    return LogInputs(raw_text or "", log_type, buckets)


# Bumped whenever the per-line payload changes shape, so payloads cached by an
# older version are not handed to a page that expects the new one.
# 2: line colouring as paint_base + highlights (replacing filepath_highlight).
# 3: per-line rule_ids and top-level wholelog_rule_ids, for rule tags.
# 4: rule_ids holds only the rules whose status is the line's verdict.
# 5: block rules (match_unit), Spor parsed types and paths; block_start and
#    block_entry_type on the lines of blocks.
# 6: alert rules never decide a verdict: alert_rule_ids and verdict_colors_line
#    per line, status_counts["A"] counts lines with an alert on top of the verdicts.
# 7: SUMMARY lines about a service or task have their program as path.
# 8: the path exclusion list covers clean and informational path rules on
#    Spor tasks and services with arguments.
# 9: SUMMARY's Run entry, Startup and other persistence lines have a path too.
ANALYSIS_PAYLOAD_FORMAT = 9


def analyze_log_text(
    raw_log_text: str, rule_set_key: str = SHARED_RULE_SET_KEY, log_type: str | None = None,
) -> dict:
    """Classify every line of a log with the rules of `rule_set_key`.

    Only rules scoped to the log's type take part; `log_type` is the stored
    type of an upload, and is detected from the text when not given.
    """
    detected_type = detect_log_type(raw_log_text or "")
    if not log_type:
        log_type = detected_type
    buckets = _get_cached_rule_buckets(rule_set_key, log_type)
    analyzed_lines = []
    warnings = _build_log_warnings(raw_log_text or "", detected_type)

    raw_text = raw_log_text or ""
    fact_buckets = buckets.get("__facts")
    tag_sources = buckets.get("__fact_tag_sources") or {}
    conditional_buckets = buckets.get("__conditional")
    # Tags are looked for only when some condition names one.
    tag_finder = buckets.get("__tag_finder") if buckets.get("__conditions_use_tags") else None
    facts = FactIndex()
    inputs = log_inputs(raw_text, log_type, buckets)
    walked, structure = inputs.walked, inputs.structure
    line_nos = [item.line_no for item in walked]
    # Lines a conditional rule matched: (index, features, main matches, conditional matches).
    pending = []

    # Pass 1: every line with the rules without conditions; facts and tags are found here.
    for item in walked:
        line = inputs.texts[item.index]
        features = inputs.features[item.index]
        flat = inputs.line_matches(item.index, line, buckets)
        entry = _line_result(line, features, buckets, flat, inputs.matched_block_text(item.index, flat))
        entry["line"] = item.text    # as the log has it (Spor: with its mark)
        analyzed_lines.append(entry)
        if tag_sources or fact_buckets is not None:
            _record_line_facts(facts, item.index, line, features, buckets, flat, entry["rule_ids"])
        if tag_finder is not None:
            tag_finder.record_line(facts, item.index, entry["rule_ids"])
        if conditional_buckets is not None:
            conditional_matches = inputs.line_matches(item.index, line, conditional_buckets)
            if conditional_matches:
                pending.append((item.index, features, flat, conditional_matches))

    fired_wholelog = _record_wholelog_facts(facts, raw_text, buckets)
    if tag_finder is not None:
        tag_finder.record_wholelog(facts, [rule.pk for rule in fired_wholelog], warnings)

    # The facts are complete now. Pass 2: the rules with conditions, only on
    # the lines they matched; they never add facts, so no condition can
    # depend on another conditional rule.
    if conditional_buckets is not None:
        conditions = buckets["__rule_conditions"]
        condition_structure = structure if buckets["__conditions_need_layout"] else None
        for index, features, flat, conditional_matches in pending:
            accepted = []
            for rule, reason, matcher in conditional_matches:
                explanation = _conditions_hold(conditions.get(rule.pk, ()), facts, index, condition_structure, line_nos)
                if explanation is not None:
                    accepted.append((rule, f"{reason}; {explanation}" if explanation else reason, matcher))
            if accepted:
                line = inputs.texts[index]
                matches = flat + accepted
                analyzed_lines[index] = _line_result(
                    line, features, buckets, matches, inputs.matched_block_text(index, matches),
                )
                analyzed_lines[index]["line"] = walked[index].text
        for rule in _fired_wholelog_rules(raw_text, conditional_buckets):
            if _conditions_hold(conditions.get(rule.pk, ()), facts, None, None, line_nos) is not None:
                fired_wholelog.append(rule)

    inputs.mark_blocks(analyzed_lines)

    alerts = [alert for entry in analyzed_lines for alert in entry.pop("_alerts")]
    alerts.extend(_wholelog_alert(rule, raw_text) for rule in fired_wholelog)
    warnings.extend(_build_alert_warnings(alerts))

    status_counts = {status: 0 for status in STATUS_PRECEDENCE}
    for entry in analyzed_lines:
        status_counts[entry["dominant_status"]] += 1
        if entry["alert_rule_ids"]:
            status_counts[ClassificationRule.STATUS_ALERT] += 1

    summary = {
        "total_lines": len(analyzed_lines),
        "matched_lines": len([line for line in analyzed_lines if line["matched"]]),
        "unknown_lines": status_counts["?"],
        "status_counts": status_counts,
        "warning_count": len(warnings),
    }

    payload = {
        "format": ANALYSIS_PAYLOAD_FORMAT,
        "lines": analyzed_lines,
        "summary": summary,
        "warnings": warnings,
        "wholelog_rule_ids": list(dict.fromkeys(rule.pk for rule in fired_wholelog)),
        "log_type": log_type,
    }
    # Optional, so payloads cached before facts existed stay valid: readers
    # take a missing key as no facts. Names are added when served
    # (fact_service.attach_fact_info), so renaming a fact needs no re-analysis.
    if facts:
        payload["facts"] = facts.payload([item.line_no for item in walked])
    return payload


def _record_line_facts(facts, index, line, features, buckets, matches, deciding_rule_ids):
    """Record the facts found on analyzed line `index`: by tag sources, from
    the line's matches of rules without conditions (`deciding_rule_ids`:
    those that decide it, and the alerts), and by fact rules."""
    tag_sources = buckets.get("__fact_tag_sources") or {}
    if tag_sources and matches:
        _record_tag_source_facts(facts, index, deciding_rule_ids, matches, tag_sources)
    fact_buckets = buckets.get("__facts")
    if fact_buckets is not None:
        for rule, _reason, _matcher in _flat_matches(line, fact_buckets, features):
            facts.add(rule.fact_id, index)


def _record_wholelog_facts(facts, raw_text, buckets) -> list:
    """Record the facts about the whole log: of whole-log fact rules, and of
    the tag sources of whole-log alert rules that fired. Returns those fired
    alert rules (rules without conditions)."""
    fired = _fired_wholelog_rules(raw_text, buckets)
    tag_sources = buckets.get("__fact_tag_sources") or {}
    if tag_sources and fired:
        _record_wholelog_tag_source_facts(facts, fired, tag_sources)
    fact_buckets = buckets.get("__facts")
    if fact_buckets is not None:
        for rule in _fired_wholelog_rules(raw_text, fact_buckets):
            facts.add(rule.fact_id)
    return fired


def find_facts(raw_text, buckets, log_type=None, tag_finder=None):
    """`(FactIndex, analyzed lines)` of a text: the facts analyze_log_text
    would find in it, without classifying anything (rule previews), and with
    a `tag_finder` (TagFinder) the tags too. The previewed rule may name a tag
    that no saved condition does, so the caller passes its own finder."""
    facts = FactIndex()
    if not finds_facts(buckets, tag_finder):
        return facts, log_layout.analyzed_lines(raw_text)
    raw_text = raw_text or ""
    inputs = log_inputs(raw_text, log_type, buckets)
    walked = inputs.walked
    for item in walked:
        find_line_facts(facts, inputs, item.index, buckets, tag_finder)
    find_wholelog_facts(facts, raw_text, buckets, tag_finder)
    return facts, walked


def finds_facts(buckets, tag_finder=None) -> bool:
    """Whether find_facts can find anything with these buckets at all."""
    return bool(buckets.get("__fact_tag_sources") or buckets.get("__facts") is not None or tag_finder is not None)


def find_line_facts(facts, inputs, index, buckets, tag_finder=None):
    """Record in `facts` what find_facts finds on analyzed line `index` of
    `inputs` (LogInputs), so a caller can look at some lines only."""
    features = inputs.features[index]
    text = inputs.texts[index]
    flat = inputs.line_matches(index, text, buckets)
    verdict_matches, alert_matches = _split_alerts(flat)
    effective, _shadowed, _label, _priority = _split_by_priority(verdict_matches)
    deciding = _deciding_rule_ids(effective) + [rule.pk for rule, _reason, _matcher in alert_matches]
    _record_line_facts(facts, index, text, features, buckets, flat, deciding)
    if tag_finder is not None:
        tag_finder.record_line(facts, index, deciding)


def find_wholelog_facts(facts, raw_text, buckets, tag_finder=None):
    """Record in `facts` what find_facts finds about the whole log (whole-log
    fact rules, alert rules that fired, warnings for tags)."""
    raw_text = raw_text or ""
    fired = _record_wholelog_facts(facts, raw_text, buckets)
    if tag_finder is not None:
        warnings = _build_log_warnings(raw_text, detect_log_type(raw_text)) if tag_finder.by_code else ()
        tag_finder.record_wholelog(facts, [rule.pk for rule in fired], warnings)


def _record_tag_source_facts(facts, index, deciding_rule_ids, matches, tag_sources):
    """Record the facts the tag sources find on a line from its matches
    (effective and shadowed)."""
    for rule, _reason, matcher in matches:
        sources = tag_sources.get(rule.pk)
        if not sources:
            continue
        fallback = _is_filepath_fallback(rule, matcher)
        for source in sources:
            if source.statuses and rule.status not in source.statuses:
                continue
            if fallback and not source.include_fallback:
                continue
            if source.decided_only and rule.pk not in deciding_rule_ids:
                continue
            facts.add(source.fact_id, index)


def _record_wholelog_tag_source_facts(facts, fired_rules, tag_sources):
    """Whole-log alert rules that fired count as a fact about the whole log
    for the tag sources of their tags."""
    for rule in fired_rules:
        for source in tag_sources.get(rule.pk, ()):
            if not source.statuses or rule.status in source.statuses:
                facts.add(source.fact_id)


_SCOPE_WORDS = {
    RuleCondition.SCOPE_BLOCK: "in its block",
    RuleCondition.SCOPE_SECTION: "in its section",
    RuleCondition.SCOPE_LOG: "in the log",
}


def _fact_evidence(facts, fact_id, scope, index, structure):
    """Where `fact_id` was found within `scope` of analyzed line `index`: the
    first such line's index, "log" for a fact about the whole log (log scope
    only), or None. `index` None stands for the whole log (whole-log rules)."""
    lines = facts.lines_of(fact_id)
    if scope == RuleCondition.SCOPE_LOG or index is None:
        if scope != RuleCondition.SCOPE_LOG:
            return None
        if lines:
            return lines[0]
        return "log" if fact_id in facts else None
    if structure is None:
        return None
    if scope == RuleCondition.SCOPE_BLOCK:
        wanted, of = structure.block_of[index], structure.block_of
    else:
        wanted, of = structure.section_of[index], structure.section_of
    for line in lines:
        if of[line] == wanted:
            return line
    return None


def condition_report(conditions, facts, index, structure, line_nos):
    """`(holds, explanation)` of a rule's conditions on analyzed line `index`
    (None: the whole log). Holding, the explanation says why every condition
    holds, e.g. 'requires "Kaspersky installed" in the log (L312)'; failing,
    why the first failing one fails, e.g. 'forbids "X" in its block (L3)'."""
    parts = []
    for condition in conditions:
        if condition.tag_id is not None:
            evidence = _fact_evidence(facts.tags, condition.tag_id, condition.scope, index, structure)
            what = f'tag "{condition.fact_name}"'
        else:
            evidence = _fact_evidence(facts, condition.fact_id, condition.scope, index, structure)
            what = f'"{condition.fact_name}"'
        where = _SCOPE_WORDS.get(condition.scope, condition.scope)
        found = None
        if evidence is not None:
            found = "the whole log" if evidence == "log" else f"L{line_nos[evidence]}"
        if condition.require:
            if evidence is None:
                return False, f'requires {what} {where} (not found)'
            parts.append(f'requires {what} {where} ({found})')
        else:
            if evidence is not None:
                return False, f'forbids {what} {where} ({found})'
            parts.append(f'forbids {what} {where} (not found)')
    return True, "; ".join(parts)


def _conditions_hold(conditions, facts, index, structure, line_nos):
    """condition_report's explanation when every condition holds, else None."""
    holds, explanation = condition_report(conditions, facts, index, structure, line_nos)
    return explanation if holds else None


def conditions_for_specs(specs) -> list:
    """The analyzer's conditions for fact_service.ConditionSpecs (a rule not
    saved yet, e.g. in a preview), with the facts' and tags' names."""
    from .models import Fact, RuleTag

    fact_names = dict(Fact.objects.filter(
        pk__in=[spec.fact_id for spec in specs if not spec.is_tag],
    ).values_list('pk', 'name'))
    tag_names = dict(RuleTag.objects.filter(
        pk__in=[spec.tag_id for spec in specs if spec.is_tag],
    ).values_list('pk', 'name'))
    return [
        _Condition(
            spec.fact_id,
            (tag_names.get(spec.tag_id) if spec.is_tag else fact_names.get(spec.fact_id)) or '?',
            spec.polarity == RuleCondition.POLARITY_REQUIRE,
            spec.scope,
            spec.tag_id,
        )
        for spec in specs
    ]
