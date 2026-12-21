"""
Shared utility functions for views module.

Contains common helpers, rate limiting, IP resolution, and auxiliary view utilities
used across multiple view domains.
"""

import io
import json
import ipaddress
import re
import zipfile

from django.shortcuts import render, redirect
from django.contrib import messages
from django.contrib.auth.models import User
from django.conf import settings
from django.core.cache import cache
from django.db import transaction
from django.db.models import Max, Q
from django.urls import reverse
from urllib.parse import parse_qsl, urlencode
from datetime import datetime, timedelta
from django.utils import timezone
from django.utils.safestring import mark_safe

from ..models import ApiRequestLog, CentralboxUsageMinute, InfectionCase, UploadedLog, Fixlist


def _purge_old_trash():
    """Delete soft-deleted records older than 7 days and all records older than 30 days.

    Records flagged `is_protected` are never purged, regardless of age.
    """
    now = timezone.now()
    trash_cutoff = now - timedelta(days=7)
    hard_cutoff = now - timedelta(days=30)
    UploadedLog.objects.trashed().filter(deleted_at__lt=trash_cutoff, is_protected=False).delete()
    Fixlist.objects.trashed().filter(deleted_at__lt=trash_cutoff, is_protected=False).delete()
    UploadedLog.objects.filter(created_at__lt=hard_cutoff, is_protected=False).delete()
    Fixlist.objects.filter(created_at__lt=hard_cutoff, is_protected=False).delete()
    _purge_old_api_request_logs()


def _purge_old_api_request_logs():
    """Delete API request log rows older than API_LOG_RETENTION_DAYS (default 90)."""
    retention_days = max(1, int(getattr(settings, 'API_LOG_RETENTION_DAYS', 90)))
    cutoff = timezone.now() - timedelta(days=retention_days)
    ApiRequestLog.objects.filter(created_at__lt=cutoff).delete()
    # centralbox per-minute call counters only matter for the current minute;
    # a week is kept for a look at recent usage.
    week_ago_minute = int((timezone.now() - timedelta(days=7)).timestamp()) // 60
    CentralboxUsageMinute.objects.filter(minute__lt=week_ago_minute).delete()


def _autoclose_stale_cases():
    """Close open infection cases with no activity in over 30 days. Excludes training cases.

    Activity mirrors the cases-list view: the latest created_at across the case itself and its
    non-deleted logs, fixlists, and notes, plus the time the case was last reopened.
    Returns the number of cases closed.
    """
    cutoff = timezone.now() - timedelta(days=30)
    candidates = (
        InfectionCase.objects.filter(
            status=InfectionCase.STATUS_OPEN,
            deleted_at__isnull=True,
            is_training=False,
        )
        .annotate(
            last_log=Max(
                'log_links__uploaded_log__created_at',
                filter=Q(log_links__uploaded_log__deleted_at__isnull=True),
            ),
            last_fixlist=Max(
                'fixlist_links__fixlist__created_at',
                filter=Q(fixlist_links__fixlist__deleted_at__isnull=True),
            ),
            last_note=Max(
                'note_entries__created_at',
                filter=Q(note_entries__deleted_at__isnull=True),
            ),
        )
    )

    stale_ids = []
    for case in candidates:
        last_activity = max(
            ts
            for ts in (case.created_at, case.reopened_at, case.last_log, case.last_fixlist, case.last_note)
            if ts is not None
        )
        if last_activity < cutoff:
            stale_ids.append(case.pk)

    return _close_stale_cases(stale_ids, cutoff)


def _close_stale_cases(stale_ids, cutoff):
    """Close the cases the scan found stale and hide their fixlists.

    The scan and this step are separate queries, so each case is checked again
    under a row lock: one closed and reopened in between (open, reopened_at
    after the cutoff) or closed by hand stays as it is. Returns the number closed.
    """
    if not stale_ids:
        return 0
    with transaction.atomic():
        closing = list(
            InfectionCase.objects.select_for_update()
            .filter(pk__in=stale_ids, status=InfectionCase.STATUS_OPEN)
            .filter(Q(reopened_at__isnull=True) | Q(reopened_at__lt=cutoff))
            .values_list('pk', flat=True)
        )
        if not closing:
            return 0
        closed = InfectionCase.objects.filter(pk__in=closing).update(status=InfectionCase.STATUS_CLOSED)
        InfectionCase.hide_fixlists_of_closed(closing)
    return closed


def _anonymous_upload_limit() -> tuple[int, int]:
    """Get configured anonymous upload rate limit and time window."""
    limit = int(getattr(settings, 'ANON_UPLOAD_RATE_LIMIT_COUNT', 15) or 15)
    window_seconds = int(getattr(settings, 'ANON_UPLOAD_RATE_LIMIT_WINDOW_SECONDS', 3600) or 3600)
    return max(1, limit), max(1, window_seconds)


def _consume_anonymous_upload_slot(client_ip: str) -> bool:
    """Check and consume one anonymous upload slot. Returns True if slot available."""
    if not client_ip:
        return True

    limit, window_seconds = _anonymous_upload_limit()
    cache_key = f'anon-upload-rate:{client_ip}'
    current_count = int(cache.get(cache_key, 0) or 0)
    if current_count >= limit:
        return False

    if current_count == 0:
        cache.add(cache_key, 1, timeout=window_seconds)
        return True

    try:
        cache.incr(cache_key)
    except ValueError:
        cache.set(cache_key, current_count + 1, timeout=window_seconds)
    return True


def _resolve_upload_recipient_username(helper_username: str):
    """Resolve helper username from route for recipient channel assignment."""
    normalized_username = (helper_username or '').strip()
    if not normalized_username:
        return None, ''
    recipient_user = User.objects.filter(username__iexact=normalized_username).first()
    if recipient_user:
        return recipient_user, ''
    return None, normalized_username


def get_action_scoped_uploads(user):
    """
    Uploads shown in UI dropdowns and accessible for read/write actions.
    
    Returns: own channel plus general channel; only the own channel for a
    restricted helper (rule_sets.visible_uploads).
    """
    from ..rule_sets import visible_uploads
    return visible_uploads(user, UploadedLog.objects.filter(
        Q(recipient_user=user) | Q(recipient_user__isnull=True)
    ))


def default_upload_channel(user):
    """The uploads / trash channel shown when none is chosen: 'all' when the
    user's profile asks for it, otherwise 'mine'."""
    from ..models import UserProfile

    try:
        profile = user.fenris_profile
    except (UserProfile.DoesNotExist, AttributeError):
        return 'mine'
    return 'all' if profile.uploads_all_channels_default else 'mine'


def merge_first_log_type(user):
    """The log type (FRST or Addition) the user's profile puts first in a merge."""
    from ..models import UserProfile

    try:
        return user.fenris_profile.merge_first_log_type
    except (UserProfile.DoesNotExist, AttributeError):
        return UserProfile.MERGE_FIRST_DEFAULT


def redirect_preserving_filters(request, target_url_name):
    """Redirect to a listing view, preserving search/filter query params from POST or GET.

    Preserves `q`, `u`, `type`, and `page` as-is. Carries the uploads `channel` filter when it
    differs from the user's default channel (see `default_upload_channel`); fixlist forms
    never submit `channel` or `type`, so they're harmless there.
    """
    params = {}
    for key in ('q', 'u', 'type', 'spam'):
        value = (request.POST.get(key) or request.GET.get(key) or '').strip()
        if value:
            params[key] = value

    channel = (request.POST.get('channel') or request.GET.get('channel') or '').strip()
    if channel and channel != default_upload_channel(request.user):
        params['channel'] = channel

    page = (request.POST.get('page') or request.GET.get('page') or '').strip()
    if page.isdigit() and page != '1':
        params['page'] = page

    if params:
        return redirect(f"{reverse(target_url_name)}?{urlencode(params)}")
    return redirect(target_url_name)


def check_missing_ids(request, requested_ids, found_ids, *, item_label, target, in_trash=False):
    """Return an error redirect if any requested IDs are missing from found_ids; else None.

    `requested_ids` is the user-submitted list (preserves order); `found_ids` is the set
    of IDs the queryset actually returned.
    """
    missing = [i for i in requested_ids if i not in found_ids]
    if not missing:
        return None
    location = ' in trash' if in_trash else ''
    messages.error(request, f'Unable to find {item_label}(s){location}: {", ".join(missing)}.')
    return redirect_preserving_filters(request, target)


def parse_date_param(raw):
    """The date of a "YYYY-MM-DD" query value (a date input), or None."""
    if not raw:
        return None
    try:
        return datetime.strptime(raw.strip(), '%Y-%m-%d').date()
    except (ValueError, AttributeError):
        return None


def non_empty_params(**params) -> dict:
    """The keyword arguments whose value is set, for building list-page query strings."""
    return {key: value for key, value in params.items() if value}


def flash_validation_errors(request, exc) -> None:
    """Show every message of a model ValidationError as an error flash."""
    for field_errors in exc.message_dict.values():
        for message in field_errors:
            messages.error(request, message)


def sanitize_return_q(raw) -> str:
    """Re-encode a caller-supplied list-page query string, dropping anything that
    is not a valid key=value pair. A hostile value like `//evil.com` yields nothing,
    so callers fall back to the plain list URL."""
    value = (raw or '').strip()
    if not value:
        return ''
    return urlencode(parse_qsl(value, keep_blank_values=True), doseq=True)


def redirect_with_return_q(url_name: str, return_q):
    """Back to a list page, keeping the filter/search the user came from."""
    safe_query = sanitize_return_q(return_q)
    if safe_query:
        return redirect(f"{reverse(url_name)}?{safe_query}")
    return redirect(url_name)


def collect_selected_ids(querydict, key: str) -> list[str]:
    """The non-blank values posted under ``key``, stripped and de-duplicated in order."""
    selected = []
    seen = set()
    for raw in querydict.getlist(key):
        normalized = str(raw).strip()
        if normalized and normalized not in seen:
            seen.add(normalized)
            selected.append(normalized)
    return selected


def safe_log_filename(uploaded_log) -> str:
    """Sanitize an upload's original filename for use as a download/archive entry name."""
    raw_name = uploaded_log.original_filename or f'{uploaded_log.upload_id}.txt'
    return re.sub(r'[\\/:*?"<>|\r\n]', '_', raw_name)[:200] or 'log.txt'


def build_uploaded_logs_zip(uploaded_logs) -> bytes:
    """Bundle uploaded logs into an in-memory zip archive and return its bytes.

    Entry names come from each log's original filename, sanitized; collisions get a
    numeric suffix so no log is silently dropped from the archive.
    """
    buffer = io.BytesIO()
    used_names = set()
    with zipfile.ZipFile(buffer, 'w', zipfile.ZIP_DEFLATED) as archive:
        for uploaded_log in uploaded_logs:
            safe_name = safe_log_filename(uploaded_log)
            candidate = safe_name
            counter = 2
            while candidate in used_names:
                stem, dot, ext = safe_name.partition('.')
                candidate = f'{stem}_{counter}{dot}{ext}' if dot else f'{safe_name}_{counter}'
                counter += 1
            used_names.add(candidate)
            archive.writestr(candidate, uploaded_log.content)
    return buffer.getvalue()


def get_client_ip(request):
    """Get client IP address from request, accounting for proxies."""
    x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
    if x_forwarded_for:
        ip = x_forwarded_for.split(',')[0]
    else:
        ip = request.META.get('REMOTE_ADDR')
    return ip


def get_valid_client_ip(request):
    """get_client_ip, normalized, or None when it is not a valid IP address.

    The leftmost X-Forwarded-For entry is whatever the client sent, so it can be
    junk; storing junk in a GenericIPAddressField fails on PostgreSQL.

    The rightmost entries are not used on purpose: behind Cloudflare and
    Railway's edge they hold infrastructure addresses shared by many visitors,
    which would make every visitor share one rate limit.
    """
    try:
        return str(ipaddress.ip_address((get_client_ip(request) or '').strip()))
    except ValueError:
        return None


def custom_404_view(request, exception):
    """Custom 404 error page."""
    return render(request, '404.html', status=404)


# What json_script escapes: JSON in a page's <script> cannot close it or start markup.
_SCRIPT_JSON_ESCAPES = {ord(ch): chr(92) + 'u%04X' % ord(ch) for ch in '<>&'}


def script_json(value):
    """`value` as JSON safe to write into an inline <script> (a JS literal):
    "<", ">" and "&" escaped as json_script does, so text from users
    (snippets, speeches) cannot close the script."""
    return mark_safe(json.dumps(value).translate(_SCRIPT_JSON_ESCAPES))
