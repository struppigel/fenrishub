"""Alerts of related logs, for the analyzer page of the open log.

The alert area shows the open log's own alerts (alert rules and the built-in
warnings); this collects those of its related logs (correlations.scope
related_upload_ids: the viewer's cases with the log, else the same forum
user's logs) from their cached analyses.
"""

from .correlations.scope import SYSTEM_DIFFERENT, related_upload_ids, system_verdicts
from .log_types import LOG_TYPE_ADDITION, LOG_TYPE_FRST, LOG_TYPE_FRST_AND_ADDITION, is_analyzed_log_type
from .models import UploadedLog
from .rule_sets import resolve_viewer_rule_set_key
from .tagging import attach_rule_tags
from .upload_utils import get_fresh_cached_analysis, schedule_cached_analysis_refresh

# The same text for every log, but about that one file: never merged.
PER_LOG_CODES = frozenset({'incomplete_logs'})


def _parts(log_type):
    """The log types a log stands for: a merged log is both of its parts."""
    if log_type == LOG_TYPE_FRST_AND_ADDITION:
        return {LOG_TYPE_FRST, LOG_TYPE_ADDITION}
    return {log_type}


def alert_source_logs(uploaded_log, user):
    """The related logs whose alerts are shown, newest first: the latest of
    each log type, without logs of the open log's own type (older or newer)
    and without logs of another machine."""
    ids, _scope, _name = related_upload_ids(uploaded_log, user)
    covered = _parts(uploaded_log.log_type)
    candidates = [
        log for log in UploadedLog.objects.filter(pk__in=ids).defer('content').order_by('-created_at', '-pk')
        if is_analyzed_log_type(log.log_type) and not _parts(log.log_type) & covered
    ]
    if not candidates:
        return []
    verdicts = system_verdicts(uploaded_log, [log.pk for log in candidates])
    chosen = []
    for log in candidates:
        if verdicts[log.pk][0] == SYSTEM_DIFFERENT or _parts(log.log_type) <= covered:
            continue
        covered |= _parts(log.log_type)
        chosen.append(log)
    return chosen


def related_alerts(uploaded_log, user):
    """(alerts, pending): the alerts of the related logs, equal ones merged,
    as {code, title, message, details, tag_ids, sources: [{upload_id, log_type}]}.

    Read from the analyses under the viewer's own rule set key, never another
    one (training helpers, turned off statuses). A log without a usable
    analysis is analyzed in the background; `pending` says one is missing."""
    rule_set_key = resolve_viewer_rule_set_key(user)
    pending = False
    found = []
    for log in alert_source_logs(uploaded_log, user):
        payload = get_fresh_cached_analysis(log, rule_set_key)
        if payload is None:
            schedule_cached_analysis_refresh(log, rule_set_key)
            payload = get_fresh_cached_analysis(log, rule_set_key)
        if payload is None:
            pending = True
            continue
        found.extend((log, warning) for warning in payload.get('warnings') or [])
    if not found:
        return [], pending

    # Only the warnings' tags are needed: no lines, so no line matching.
    attach_rule_tags({'lines': [], 'warnings': [warning for _log, warning in found]}, {})
    merged = {}
    for log, warning in found:
        code, title, message = (warning.get(field) or '' for field in ('code', 'title', 'message'))
        alert = merged.setdefault(
            (title, message, log.pk if code in PER_LOG_CODES else None),
            {'code': code, 'title': title, 'message': message, 'details': [], 'tag_ids': [], 'sources': []},
        )
        alert['details'] += [detail for detail in warning.get('details') or [] if detail not in alert['details']]
        alert['tag_ids'] = sorted({*alert['tag_ids'], *warning['tag_ids']})
        source = {'upload_id': log.upload_id, 'log_type': log.log_type}
        if source not in alert['sources']:
            alert['sources'].append(source)
    return list(merged.values()), pending
