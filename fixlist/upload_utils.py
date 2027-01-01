"""Upload merge and soft-delete utilities."""
import json
import logging
import threading

from django.conf import settings
from django.core.serializers.json import DjangoJSONEncoder
from django.db import IntegrityError, transaction
from django.utils import timezone

from .analyzer import ANALYSIS_PAYLOAD_FORMAT, analyze_log_text
from . import background, trash
from .log_types import LOG_TYPE_ADDITION, LOG_TYPE_FRST, analysis_log_type_fresh, is_analyzed_log_type
from .models import UploadedLog, UploadedLogAnalysis
from .rule_sets import resolve_effective_rule_set_key, split_viewer_key, with_off_statuses

logger = logging.getLogger(__name__)


def get_fresh_cached_analysis(uploaded_log: UploadedLog, rule_set_key: str):
    """Return the cached analyzer payload for (upload, rule set), or None if unusable.

    A cache row is unusable when the upload's content changed since it was
    written, when an older analyzer wrote it in a shape no longer produced, or
    when it was analyzed as another log type (log_types.analysis_log_type_fresh).
    tagging.fresh_analyses_any_key is the same test in SQL.
    """
    cached = UploadedLogAnalysis.objects.filter(
        upload=uploaded_log, rule_set_key=rule_set_key,
    ).first()
    if (
        cached is None
        or cached.source_content_hash != uploaded_log.content_hash
        or not isinstance(cached.payload, dict)
        or cached.payload.get('format') != ANALYSIS_PAYLOAD_FORMAT
        or not analysis_log_type_fresh(cached.payload.get('log_type'), uploaded_log.log_type)
    ):
        return None
    return cached.payload


def store_cached_analysis(uploaded_log: UploadedLog, rule_set_key: str, analysis: dict, line_tags=None) -> None:
    """Write `analysis` as the cached payload for (upload, rule set), with its line tag matches.

    The one writer of cached analyses. A shared analysis also refreshes the
    tag sources of the log's /stats/ snapshot, so the stats count the tags
    that log search and the uploads list find in the same cache row.
    `line_tags` is computed when not given. The analysis's fact rows
    (UploadedLogFact) and rule hits (UploadedLogRuleHit) are written with it,
    by UploadedLogAnalysis.save().
    """
    from .rule_sets import SHARED_RULE_SET_KEY
    from .models import sync_stat_tag_sources
    from .tagging import compute_line_tags

    if line_tags is None:
        line_tags = compute_line_tags(analysis)
    UploadedLogAnalysis.objects.update_or_create(
        upload=uploaded_log,
        rule_set_key=rule_set_key,
        defaults={
            'payload': analysis,
            'source_content_hash': uploaded_log.content_hash,
            'line_tags': line_tags,
        },
    )
    if rule_set_key == SHARED_RULE_SET_KEY:
        sync_stat_tag_sources(uploaded_log.pk, analysis, line_tags)


def get_or_compute_upload_analysis(uploaded_log: UploadedLog, rule_set_key: str):
    """Return ``(payload, computed)`` for (upload, rule set).

    Serves the cached payload when it is fresh; otherwise runs the analyzer and
    caches the result. Never touches the count_* stats on the upload, which
    reflect the assigned recipient's view only.
    """
    payload = get_fresh_cached_analysis(uploaded_log, rule_set_key)
    if payload is not None:
        return payload, False
    payload = analyze_log_text(uploaded_log.content, rule_set_key, uploaded_log.log_type)
    try:
        store_cached_analysis(uploaded_log, rule_set_key, payload)
    except Exception:
        logger.exception('Failed to cache analysis for upload_id=%s', uploaded_log.upload_id)
    return payload, True


# An analysis takes up to seconds of CPU that page loads in this process need
# too: the ones started by looking at logs (view rescans, missing or outdated
# analyses) run one after the other. Uploads do not wait for them.
_view_analysis_turn = threading.Lock()
# How long a log counts as being analyzed: longer than it may wait for its turn.
_VIEW_ANALYSIS_LOCK_SECONDS = 1800
# After a failure page loads wait this long before they try again.
_FAILED_REFRESH_PAUSE_SECONDS = 300


def _refresh_lock_key(upload_pk: int, rule_set_key: str) -> str:
    return f'analysis-refresh:{upload_pk}:{rule_set_key}'


def _refresh_cached_analysis_in_thread(upload_pk: int, rule_set_key: str, force: bool = False) -> None:
    from django.core.cache import cache

    try:
        upload = UploadedLog.objects.get(pk=upload_pk)
        if force:
            store_cached_analysis(
                upload, rule_set_key, analyze_log_text(upload.content, rule_set_key, upload.log_type),
            )
        else:
            get_or_compute_upload_analysis(upload, rule_set_key)
        # Done: a rescan may drop the row again before the lock runs out. After
        # a failure it stays, so page loads do not repeat it at once.
        if get_fresh_cached_analysis(upload, rule_set_key) is not None:
            cache.delete(_refresh_lock_key(upload_pk, rule_set_key))
    except Exception:
        logger.exception('Background analysis cache refresh failed (upload_pk=%s)', upload_pk)
        cache.touch(_refresh_lock_key(upload_pk, rule_set_key), _FAILED_REFRESH_PAUSE_SECONDS)


def _refresh_cached_analysis_in_turn(upload_pk: int, rule_set_key: str, force: bool) -> None:
    with _view_analysis_turn:
        _refresh_cached_analysis_in_thread(upload_pk, rule_set_key, force)


def schedule_cached_analysis_refresh(upload: UploadedLog, rule_set_key: str, force: bool = False) -> bool:
    """Re-run the analyzer for (upload, rule set) off the request thread and
    cache the result, e.g. when the cached payload predates the current
    analyzer format. Only the cache row is written, never the count_* stats.
    A usable cached payload is kept unless `force` is set (rules changed since).
    A short cache lock keeps repeated page loads from starting duplicate runs.
    Returns True when a refresh was started."""
    from django.core.cache import cache

    if not cache.add(_refresh_lock_key(upload.pk, rule_set_key), 1, timeout=_VIEW_ANALYSIS_LOCK_SECONDS):
        return False
    if getattr(settings, 'TESTING', False):
        _refresh_cached_analysis_in_thread(upload.pk, rule_set_key, force)
        return True
    background.start(
        _refresh_cached_analysis_in_turn, upload.pk, rule_set_key, force, name=f'analysis-refresh-{upload.pk}',
    )
    return True


def _recalculate_analysis_stats_in_thread(upload_pk: int) -> None:
    try:
        upload = UploadedLog.objects.get(pk=upload_pk)
        upload.recalculate_analysis_stats()
    except Exception:
        logger.exception('Background analysis_stats recalculation failed (upload_pk=%s)', upload_pk)
        return
    # A recipient who turned rule statuses off is shown an analysis without
    # them: ready when they open the log.
    viewer_key = with_off_statuses(resolve_effective_rule_set_key(upload), upload.recipient_user)
    if split_viewer_key(viewer_key)[1] and is_analyzed_log_type(upload.log_type):
        _refresh_cached_analysis_in_thread(upload_pk, viewer_key)
    try:
        # Look up the log's SHA256s on centralbox while nobody waits for it, so
        # the verdicts are usually there when the log is opened. Does nothing
        # when centralbox is off, paused or failing (see centralbox.py).
        from .centralbox import check_upload_hashes, is_available

        if is_available():
            check_upload_hashes(upload)
    except Exception:
        logger.exception('Background centralbox check failed (upload_pk=%s)', upload_pk)
    try:
        # Queue fresh lookups for the likely malicious hashes of this log and
        # its forum user's recent logs (worked off slowly, see centralbox_auto.py).
        from .centralbox_auto import enqueue_for_upload

        enqueue_for_upload(upload)
    except Exception:
        logger.exception('Queueing automatic fresh lookups failed (upload_pk=%s)', upload_pk)


def schedule_analysis_stats_recalc(upload: UploadedLog) -> None:
    """Recalculate analysis stats off the request thread so the upload response
    can return immediately. Runs synchronously under the test runner so existing
    assertions about post-upload stat values remain valid."""
    if getattr(settings, 'TESTING', False):
        upload.recalculate_analysis_stats()
        return
    background.start(_recalculate_analysis_stats_in_thread, upload.pk, name=f'analysis-stats-{upload.pk}')


def _analysis_if_changed(upload: UploadedLog, rule_set_key: str):
    """A new analysis of (upload, rule set), or None when the cached one already says the same."""
    analysis = analyze_log_text(upload.content, rule_set_key, upload.log_type)
    # The cached payload went through JSON, so compare what this one would be stored as.
    if get_fresh_cached_analysis(upload, rule_set_key) == json.loads(json.dumps(analysis, cls=DjangoJSONEncoder)):
        return None
    return analysis


def _rescan_viewed_log(upload_pk: int, viewer_key: str) -> None:
    """Analyze a log again with the current rules; writes only when a result changed.

    A rewrite with equal results would still outdate the correlations cached
    for the log and its related logs, so every page view would compute them anew.
    """
    from .rule_sets import OFF_MARK, SHARED_RULE_SET_KEY

    upload = UploadedLog.objects.get(pk=upload_pk)
    stats_keys = {SHARED_RULE_SET_KEY, resolve_effective_rule_set_key(upload)}
    # Without a usable analysis there is nothing to compare: the recalculation
    # makes it, and analyzing first would do the same work twice.
    if (
        any(get_fresh_cached_analysis(upload, key) is None for key in stats_keys)
        or any(_analysis_if_changed(upload, key) is not None for key in stats_keys)
    ):
        # The recalculation drops the analyses without turned off statuses:
        # make them again, or their helpers find the log without verdicts.
        other_keys = set(UploadedLogAnalysis.objects.filter(
            upload=upload, rule_set_key__contains=OFF_MARK,
        ).values_list('rule_set_key', flat=True))
        upload.recalculate_analysis_stats()
    else:
        other_keys = set()
    for key in (other_keys | {viewer_key}) - stats_keys:
        analysis = _analysis_if_changed(upload, key)
        if analysis is not None:
            store_cached_analysis(upload, key, analysis)


def _rescan_lock_key(upload_pk: int, viewer_key: str) -> str:
    return f'view-rescan:{upload_pk}:{viewer_key}'


_RESCAN_STAMP_SECONDS = 24 * 3600


def _rescan_stamp_key(upload_pk: int, viewer_key: str) -> str:
    return f'view-rescan-done:{upload_pk}:{viewer_key}'


def _rescan_stamp(upload: UploadedLog):
    """What the result of a view rescan depends on, or None when unknown.

    Both the rules version (facts, exclusions, rule sets) and the rules'
    fingerprint: not every path that writes rules bumps the version. The
    analyzer's code is not in it: stamps are kept in this process's cache,
    which a deploy clears."""
    from .analyzer import _current_rules_version
    from .tagging import _rules_fingerprint

    version = _current_rules_version()
    if version is None:
        return None
    return (
        upload.content_hash, upload.log_type, resolve_effective_rule_set_key(upload), version, _rules_fingerprint(),
    )


def _rescan_is_current(upload: UploadedLog, viewer_key: str) -> bool:
    """Whether the last view rescan already used the current rules and text, and its result is still there."""
    from django.core.cache import cache

    from .tagging import fresh_analyses_any_key

    done = cache.get(_rescan_stamp_key(upload.pk, viewer_key))
    return (
        done is not None
        and done == _rescan_stamp(upload)
        and fresh_analyses_any_key([upload.pk]).filter(rule_set_key=viewer_key).exists()
    )


def _rescan_viewed_log_in_thread(upload_pk: int, viewer_key: str) -> None:
    from django.core.cache import cache

    try:
        with _view_analysis_turn:
            # Taken first: a rule saved during the rescan leaves an outdated stamp.
            stamp = _rescan_stamp(UploadedLog.objects.defer('content').get(pk=upload_pk))
            _rescan_viewed_log(upload_pk, viewer_key)
        if stamp is not None:
            cache.set(_rescan_stamp_key(upload_pk, viewer_key), stamp, timeout=_RESCAN_STAMP_SECONDS)
    except Exception:
        logger.exception('Background rescan of a viewed log failed (upload_pk=%s)', upload_pk)
    finally:
        cache.delete(_rescan_lock_key(upload_pk, viewer_key))


def schedule_view_rescan(upload: UploadedLog, viewer_key: str) -> bool:
    """Rescan a log someone opened, off the request thread, so the next load shows
    the verdicts and stats of the current rules. `viewer_key` is the rule set key
    the page shows. One rescan at a time per log and key; none for trashed logs,
    for log types the rules do not apply to, and when neither the log nor the
    rules changed since the last one. Returns True when one was started."""
    from django.core.cache import cache

    if upload.deleted_at is not None or not is_analyzed_log_type(upload.log_type):
        return False
    if _rescan_is_current(upload, viewer_key):
        return False
    if not cache.add(_rescan_lock_key(upload.pk, viewer_key), 1, timeout=_VIEW_ANALYSIS_LOCK_SECONDS):
        return False
    if getattr(settings, 'TESTING', False):
        _rescan_viewed_log_in_thread(upload.pk, viewer_key)
        return True
    background.start(_rescan_viewed_log_in_thread, upload.pk, viewer_key, name=f'view-rescan-{upload.pk}')
    return True


def start_reanalysis_process(log_type: str | None, only_untagged: bool) -> int:
    """Start `manage.py reanalyze_logs` for one log type (None: every type) as a
    separate low-priority process; returns its pid."""
    args = ['reanalyze_logs', *(['--all-types'] if log_type is None else ['--log-type', log_type])]
    if only_untagged:
        args.append('--only-untagged')
    return _start_command_process(args)


def start_rebuild_rows_process() -> int:
    """Start `manage.py rebuild_analysis_rows` as a separate low-priority process; returns its pid."""
    return _start_command_process(['rebuild_analysis_rows'])


def _start_command_process(command_args) -> int:
    """Start `manage.py <command_args>` as a separate low-priority process; returns its pid.

    A process of its own, not a thread, so it gets a lower OS priority than
    the web workers and outlives a worker restart. Its output goes to the
    server's own stdout/stderr (the deploy log).
    """
    import subprocess
    import sys

    args = [sys.executable, str(settings.BASE_DIR / 'manage.py'), *command_args]
    if sys.platform == 'win32':
        platform_kwargs = {
            'creationflags': subprocess.BELOW_NORMAL_PRIORITY_CLASS | subprocess.CREATE_NEW_PROCESS_GROUP,
        }
    else:
        # The commands lower their own priority with os.nice (lower_process_priority).
        platform_kwargs = {'start_new_session': True}
    process = subprocess.Popen(
        args, stdin=subprocess.DEVNULL, close_fds=True, cwd=str(settings.BASE_DIR), **platform_kwargs,
    )
    return process.pid


def soft_delete_uploaded_log(log: UploadedLog) -> None:
    """Move an uploaded log to trash (soft delete)."""
    trash.soft_delete(log)


def restore_uploaded_log(log: UploadedLog) -> None:
    """Restore a trashed uploaded log.

    A log the spam filter trashed loses its spam mark, its hits count as false
    positives, one caught at upload joins its forum user's cases as a new upload
    would, and it is analyzed now (spam caught at upload never was).
    Any restored log is exempt from the spam filter from then on.
    """
    log.spam_exempt = True
    if not log.is_spam:
        trash.restore(log, 'spam_exempt')
        return
    from .models import SpamFilterHit, auto_assign_uploaded_log_to_infection_cases
    from .spam_filter import mark_restored

    # Only a log caught at upload skipped the case assignment of new logs; one
    # trashed later went through it already (and may have been moved since).
    caught_at_upload = log.spam_hits.filter(source=SpamFilterHit.SOURCE_UPLOAD).exists()
    log.is_spam = False
    log.spam_rule = None
    trash.restore(log, 'spam_exempt', 'is_spam', 'spam_rule')
    mark_restored(log)
    if caught_at_upload:
        auto_assign_uploaded_log_to_infection_cases(log)
    schedule_analysis_stats_recalc(log)


def resolve_ordered_logs_for_merge(selected_ids: list[str], scoped_qs):
    """Validate a merge selection and return logs in the order they were selected.

    Returns (ordered_logs, error_message). ordered_logs is empty when an error
    occurred. Shared by the uploads list and the case detail view so both
    surface identical error messages.
    """
    if len(selected_ids) < 2:
        return [], 'Select at least two uploads to merge.'

    selected_logs = list(
        scoped_qs.filter(upload_id__in=selected_ids, deleted_at__isnull=True)
    )
    logs_by_id = {entry.upload_id: entry for entry in selected_logs}
    missing_ids = [upload_id for upload_id in selected_ids if upload_id not in logs_by_id]
    if missing_ids:
        return [], f'Unable to find upload(s): {", ".join(missing_ids)}.'

    # Merging moves every source log to trash, so protected logs can't take part.
    protected_ids = sorted(log.upload_id for log in selected_logs if log.is_protected)
    if protected_ids:
        return [], (
            f'Deletion-protected, cannot merge: {", ".join(protected_ids)}. '
            'Remove protection first.'
        )

    ordered_logs = [logs_by_id[upload_id] for upload_id in selected_ids]
    return ordered_logs, None


def order_logs_for_merge(logs: list[UploadedLog], first_log_type: str) -> list[UploadedLog]:
    """The logs in the order their content is merged: `first_log_type` (FRST or
    Addition) before the other of the two.

    Only FRST and Addition logs trade places among themselves; every other log
    keeps its position, and logs of one type keep their order.
    """
    pair = (LOG_TYPE_FRST, LOG_TYPE_ADDITION)
    sorted_pair = iter(sorted(
        (log for log in logs if log.log_type in pair),
        key=lambda log: log.log_type != first_log_type,
    ))
    return [next(sorted_pair) if log.log_type in pair else log for log in logs]


def merge_log_content(logs: list[UploadedLog]) -> str:
    """Merge content from multiple UploadedLog objects."""
    merged_parts = []
    for index, uploaded_log in enumerate(logs):
        piece = uploaded_log.content or ''
        if index > 0 and merged_parts and not merged_parts[-1].endswith('\n'):
            merged_parts[-1] = f"{merged_parts[-1]}\n"
        merged_parts.append(piece)
    return ''.join(merged_parts)


def _unique_trash_upload_id(original_id: str) -> str:
    """
    Build a unique trash upload_id by appending '-trsh', or '-trsh-N' on collision.

    Mirrors the collision-retry pattern in UploadedLog._generate_unique_upload_id:
    prefer the clean form, then fall back to a counter suffix.
    """
    base = f"{original_id}-trsh"
    if not UploadedLog.objects.filter(upload_id=base).exists():
        return base
    for counter in range(2, 1000):
        candidate = f"{base}-{counter}"
        if not UploadedLog.objects.filter(upload_id=candidate).exists():
            return candidate
    raise IntegrityError(
        f'Unable to generate a unique trash upload_id for {original_id}.'
    )


def execute_merge(
    ordered_logs: list[UploadedLog],
    forum_username: str,
    recipient_user,
    first_log_type: str,
    created_by=None,
) -> UploadedLog:
    """
    Execute merge of multiple uploads.

    - Retains the upload_id of the first log
    - Moves other logs to trash (rename with -trsh suffix, with counter on collision)
    - Creates merged record with combined content, FRST and Addition logs
      ordered by `first_log_type` (order_logs_for_merge)
    - Schedules analysis stats for merged record (best-effort, off-thread)

    Returns the merged UploadedLog instance.
    """
    if not ordered_logs:
        raise ValueError("Cannot merge empty list of logs")

    retained_id = ordered_logs[0].upload_id
    merged_content = merge_log_content(order_logs_for_merge(ordered_logs, first_log_type))
    now = timezone.now()

    with transaction.atomic():
        for log in ordered_logs:
            log.upload_id = _unique_trash_upload_id(log.upload_id)
            log.deleted_at = now
            log.save(update_fields=['upload_id', 'deleted_at'])

        merged_log = UploadedLog.objects.create(
            upload_id=retained_id,
            forum_username=forum_username,
            original_filename='merged-logs.txt',
            content=merged_content,
            created_by=created_by,
            recipient_user=recipient_user,
        )

    # Best-effort stat recalculation; failures here must not invalidate the merge,
    # so this runs outside the atomic block.
    #
    # A merged log is the largest content in the system (every source log
    # concatenated), and analysis is linear in line count -- running it inline
    # blew Gunicorn's worker timeout and killed the request with a 500 *after*
    # the merge had already committed. Log type and scan date are cheap and are
    # persisted here because the recalc thread re-reads the row by pk and needs
    # log_type to decide whether to analyse at all; the analysis itself goes
    # off-thread, exactly as every upload path already does.
    try:
        merged_log.recalculate_log_type()
        merged_log.recalculate_scan_date()
    except Exception:
        logger.exception("Failed to recalculate log type/scan date for merged upload %s", retained_id)
    schedule_analysis_stats_recalc(merged_log)

    return merged_log
