"""The spam filter: moderators' SpamFilterRules trash matching anonymous uploads.

A rule matches a log when every condition it sets holds: its content length
lies within the rule's bounds and each of its regexes is found in its field
(content, forum username, filename, detected log type). The upload view asks
`match_rule` before saving an anonymous upload; a spam log is saved straight
into the trash, never analyzed, and a SpamFilterHit records it for the
statistics. Logged-in users' uploads are never filtered.
"""
import logging
import time

from django.db import IntegrityError, transaction
from django.db.models import Count, Max
from django.db.models.functions import Length
from django.utils import timezone

from . import regex_engine
from .models import SpamFilterHit, SpamFilterRule, UploadedLog, UploadedLogStat

logger = logging.getLogger(__name__)

# Logs the "apply to existing" preview lists at most.
PREVIEW_LIMIT = 500
# The rule form's preview: the newest live logs it tests a draft rule on, and
# how long it may take (contents of whole logs are read for a content regex).
DRAFT_PREVIEW_MAX_LOGS = 200
DRAFT_PREVIEW_TIME_BUDGET_S = 3.0
# "Apply to existing" tests the newest logs only, within a time budget that
# keeps the request well inside the worker timeout; apply again for older ones.
APPLY_SCAN_MAX_LOGS = 2000
APPLY_SCAN_TIME_BUDGET_S = 10.0

_CACHE = {'version': None, 'rules': []}


class CompiledRule:
    """A rule with its patterns compiled, ready to test a log's fields."""

    def __init__(self, rule: SpamFilterRule):
        self.rule = rule
        self.min_length = rule.min_content_length
        self.max_length = rule.max_content_length
        self.checks = []
        self.valid = True
        for upload_field, pattern, _label in rule.patterns():
            # The content is a whole log: ^ and $ anchor at each line.
            compiled = regex_engine.compile(
                pattern, ignore_case=rule.ignore_case, multiline=upload_field == 'content', fallback=False,
            )
            if compiled is None:
                # A pattern that no longer compiles (e.g. stored before re2 was
                # installed) disables the rule instead of matching everything.
                logger.warning('Spam rule %s has a pattern that does not compile: %r', rule.pk, pattern)
                self.valid = False
            self.checks.append((upload_field, compiled))
        if not self.checks and not rule.has_length_bounds():
            self.valid = False

    def length_ok(self, length: int) -> bool:
        if self.min_length is not None and length < self.min_length:
            return False
        if self.max_length is not None and length > self.max_length:
            return False
        return True

    def needs_content(self) -> bool:
        return any(upload_field == 'content' for upload_field, _compiled in self.checks)

    def matches(self, fields: dict, content_length: int | None = None) -> bool:
        """Whether `fields` match; `content_length` stands in for the content's
        length when the content itself was not loaded."""
        if not self.valid:
            return False
        if content_length is None:
            content_length = len(fields.get('content') or '')
        if not self.length_ok(content_length):
            return False
        return all(compiled.search(fields.get(upload_field) or '') for upload_field, compiled in self.checks)


def _rules_version():
    agg = SpamFilterRule.objects.filter(is_enabled=True).aggregate(n=Count('id'), m=Max('updated_at'))
    return (agg['n'] or 0, agg['m'].isoformat() if agg['m'] else '')


def _compiled_rules():
    """The enabled rules, compiled; rebuilt when one is added, edited, toggled or deleted."""
    version = _rules_version()
    if _CACHE['version'] != version:
        _CACHE['rules'] = [CompiledRule(rule) for rule in SpamFilterRule.objects.filter(is_enabled=True).order_by('id')]
        _CACHE['version'] = version
    return _CACHE['rules']


def _fields(*, content, forum_username, original_filename, log_type) -> dict:
    return {
        'content': content or '',
        'forum_username': forum_username or '',
        'original_filename': original_filename or '',
        'log_type': log_type or '',
    }


def match_rule(*, content, forum_username, original_filename, log_type):
    """The first enabled rule (by id) the upload matches, or None.

    Never raises: a broken filter must not stop uploads.
    """
    try:
        fields = _fields(
            content=content, forum_username=forum_username,
            original_filename=original_filename, log_type=log_type,
        )
        return _first_match(_compiled_rules(), fields, None)
    except Exception:
        logger.exception('Spam filter failed; the upload is kept')
    return None


def _hit(rule, source, *, upload_pk, upload_id, forum_username, original_filename, log_type, content_length):
    return SpamFilterHit(
        rule=rule,
        rule_name=rule.name,
        upload_id=upload_pk,
        upload_id_text=upload_id or '',
        source=source,
        forum_username=(forum_username or '')[:100],
        original_filename=(original_filename or '')[:255],
        log_type=(log_type or '')[:32],
        content_length=content_length,
    )


def record_hit(rule: SpamFilterRule, upload: UploadedLog, source: str) -> SpamFilterHit:
    hit = _hit(
        rule, source, upload_pk=upload.pk, upload_id=upload.upload_id, forum_username=upload.forum_username,
        original_filename=upload.original_filename, log_type=upload.log_type,
        content_length=len(upload.content or ''),
    )
    hit.save()
    return hit


def _first_match(compiled_rules, fields, content_length):
    for compiled in compiled_rules:
        if compiled.matches(fields, content_length):
            return compiled.rule
    return None


def _log_rows(qs, needs_content):
    """`qs` as dicts of the fields a rule tests, with the content's length
    computed by the database; the content itself only when `needs_content`."""
    columns = [
        'pk', 'upload_id', 'forum_username', 'original_filename', 'log_type', 'content_chars',
        'created_at', 'deleted_at', 'is_protected', 'spam_exempt', 'is_spam',
        'created_by_id', 'uploaded_logged_in', 'recipient_user__username',
    ]
    if needs_content:
        columns.append('content')
    return qs.annotate(content_chars=Length('content')).values(*columns)


def _row_fields(row):
    return _fields(
        content=row.get('content', ''), forum_username=row['forum_username'],
        original_filename=row['original_filename'], log_type=row['log_type'],
    )


def _scan(rows, match, *, max_logs, time_budget_s):
    """Run `match(row)` over the first `max_logs` of `rows` until the time
    budget runs out; ``(matches [(row without content, result)], scanned, timed out)``."""
    deadline = time.monotonic() + time_budget_s
    scanned = 0
    matches = []
    for row in rows[:max_logs].iterator(chunk_size=20):
        if time.monotonic() > deadline:
            return matches, scanned, True
        scanned += 1
        result = match(row)
        if result:
            row.pop('content', None)
            matches.append((row, result))
    return matches, scanned, False


def _filterable_logs():
    """The logs the spam filter may trash: live, not deletion-protected, never
    restored from the trash, and not from a logged-in user (uploaded while
    logged in, a helper's copy, or a merge). Logs from before uploads recorded
    that (uploaded_logged_in None) are included; "apply to existing" leaves
    them unchecked."""
    return (
        UploadedLog.objects.live()
        .filter(is_protected=False, spam_exempt=False, created_by__isnull=True)
        .exclude(uploaded_logged_in=True)
    )


def _scan_filterable_logs(upload_ids=None, *, max_logs=None, time_budget_s=None):
    """``(matches [(row, rule)], scanned, timed out)``: the filterable logs
    (newest first) an enabled rule matches, each with the first rule that does,
    as at upload. The content is read only when an enabled rule has a content
    regex; length bounds use the length the database computes. Without
    `max_logs` / `time_budget_s`, the "apply to existing" limits apply."""
    max_logs = APPLY_SCAN_MAX_LOGS if max_logs is None else max_logs
    time_budget_s = APPLY_SCAN_TIME_BUDGET_S if time_budget_s is None else time_budget_s
    compiled_rules = [compiled for compiled in _compiled_rules() if compiled.valid]
    if not compiled_rules:
        return [], 0, False
    qs = _filterable_logs()
    if upload_ids is not None:
        qs = qs.filter(upload_id__in=list(upload_ids))
    rows = _log_rows(
        qs.order_by('-created_at', '-id'), any(compiled.needs_content() for compiled in compiled_rules),
    )
    return _scan(
        rows, lambda row: _first_match(compiled_rules, _row_fields(row), row['content_chars'] or 0),
        max_logs=max_logs, time_budget_s=time_budget_s,
    )


def preview_draft_rule(rule: SpamFilterRule, *, max_logs=DRAFT_PREVIEW_MAX_LOGS,
                       time_budget_s=DRAFT_PREVIEW_TIME_BUDGET_S) -> dict:
    """The newest logs an unsaved rule matches, for the rule form.

    Tests up to `max_logs` of the newest logs of all channels, trashed ones
    included for testing a rule on known spam, and stops when the time budget
    runs out. Rows carry the flags that explain why a match would not be
    trashed (in the trash already, protected, restored, from a helper).
    Returns ``{logs_scanned, timed_out, matches: [row dicts without content]}``.
    """
    compiled = CompiledRule(rule)
    if not compiled.valid:
        return {'logs_scanned': 0, 'timed_out': False, 'matches': []}
    rows = _log_rows(UploadedLog.objects.order_by('-created_at', '-id'), compiled.needs_content())
    matches, scanned, timed_out = _scan(
        rows, lambda row: compiled.matches(_row_fields(row), row['content_chars'] or 0),
        max_logs=max_logs, time_budget_s=time_budget_s,
    )
    return {'logs_scanned': scanned, 'timed_out': timed_out, 'matches': [row for row, _matched in matches]}


def matching_live_logs(limit: int = PREVIEW_LIMIT) -> dict:
    """The filterable logs the enabled rules match, for "apply to existing".

    Returns ``{logs (up to `limit`, newest first, without their content, each
    with `matched_rule` set), total, scanned, stopped_early}``; a scan stopped
    by its log cap or time budget covers the newest logs only.
    """
    matches, scanned, timed_out = _scan_filterable_logs()
    stopped_early = timed_out or (scanned >= APPLY_SCAN_MAX_LOGS and _filterable_logs().count() > scanned)
    shown = {row['pk']: rule for row, rule in matches[:limit]}
    logs = list(
        UploadedLog.objects.filter(pk__in=shown).defer('content')
        .select_related('recipient_user').order_by('-created_at', '-id')
    )
    for log in logs:
        log.matched_rule = shown[log.pk]
    return {'logs': logs, 'total': len(matches), 'scanned': scanned, 'stopped_early': stopped_early}


def trash_as_spam(upload_ids) -> int | None:
    """Trash the given filterable logs that an enabled rule still matches; returns how many.

    Their statistics rows go too: spam stays out of /stats/ (a restore brings
    the row back). None when a matching rule was deleted meanwhile (nothing is
    trashed then).
    """
    upload_ids = list(upload_ids)
    matches, _scanned, _timed_out = _scan_filterable_logs(
        upload_ids, max_logs=len(upload_ids), time_budget_s=float('inf'),
    )
    if not matches:
        return 0
    pks_by_rule = {}
    for row, rule in matches:
        pks_by_rule.setdefault(rule, []).append(row['pk'])
    try:
        _trash_matches(matches, pks_by_rule)
    except IntegrityError:
        logger.warning('A spam rule vanished while trashing logs as spam; nothing trashed')
        return None
    return len(matches)


def _trash_matches(matches, pks_by_rule):
    now = timezone.now()
    with transaction.atomic():
        for rule, pks in pks_by_rule.items():
            logs = UploadedLog.objects.filter(pk__in=pks)
            logs.update(is_spam=True, spam_rule=rule)
            logs.move_to_trash(now)
        UploadedLogStat.objects.filter(source_id__in=[row['pk'] for row, _rule in matches]).delete()
        SpamFilterHit.objects.bulk_create([
            _hit(
                rule, SpamFilterHit.SOURCE_RETROACTIVE, upload_pk=row['pk'], upload_id=row['upload_id'],
                forum_username=row['forum_username'], original_filename=row['original_filename'],
                log_type=row['log_type'], content_length=row['content_chars'] or 0,
            )
            for row, rule in matches
        ])


def mark_restored(log: UploadedLog) -> None:
    """A moderator brought a spam log back: its hits become false positives."""
    SpamFilterHit.objects.filter(upload=log, restored_at__isnull=True).update(restored_at=timezone.now())
