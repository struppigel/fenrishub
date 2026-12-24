"""
Log analyzer views and APIs.

Handles: analyzing logs, inspecting lines, previewing rules, persisting rule changes, and status updates.
"""

import json
import logging
import re
import urllib.error
import urllib.parse
import urllib.request

logger = logging.getLogger(__name__)

from django.shortcuts import get_object_or_404
from django.contrib.auth.decorators import login_required
from django.views.decorators.http import require_http_methods
from django.http import HttpResponse, HttpResponseBadRequest, HttpResponseRedirect, JsonResponse
from django.shortcuts import render
from django.urls import reverse
from django.utils.html import escape
from django.utils.safestring import mark_safe

from ..account_advice import attach_account_advice
from ..analyzer import (
    analyze_log_text, parse_rule_for_line, parse_rule_line, inspect_line_matches,
    VALID_STATUSES,
)
from ..rule_utils import MAX_BLOCK_CHARS, MAX_BLOCK_LINES
from ..centralbox import is_available as centralbox_is_available
from ..log_types import LOG_TYPE_NAME_RE
from ..models import ClassificationRule, Fixlist, UploadedLog, known_log_type_names
from ..rule_sets import (
    SHARED_RULE_SET_KEY,
    can_see_upload,
    is_rule_restricted,
    off_statuses,
    resolve_effective_rule_set_key,
    resolve_viewer_rule_set_key,
    visible_uploads,
)
from ..fact_service import attach_fact_info
from ..tagging import attach_rule_tags, attach_tags_to_matches
from ..upload_utils import get_fresh_cached_analysis, store_cached_analysis
from ..validators import PayloadValidator
from ..rule_utils import (
    _normalize_pending_changes, _build_pending_rule_preview,
    _persist_selected_pending_rules,
)
from .auth import DEFAULT_ANALYZER_FIXLIST_TEMPLATE, effective_analyzer_fixlist_template
from .guest import deny_guests, guest_or_login_required, is_guest_request
from .snippets import analyzer_snippets_for, shared_tag_snippets_for
from .speeches import analyzer_speeches_for, shared_tag_speeches_for
from .utils import get_action_scoped_uploads, script_json

# Analysis payloads with sorted keys: the cached one comes back from the
# database (Postgres JSONB reorders keys), the fresh one from the analyzer, and
# the page compares their JSON text to skip redrawing an unchanged analysis.
ANALYSIS_JSON_PARAMS = {'sort_keys': True}


@guest_or_login_required
@require_http_methods(["GET"])
def log_analyzer_view(request):
    """Render log analyzer tool."""
    if is_guest_request(request):
        return render(
            request,
            'log_analyzer.html',
            {
                'uploaded_logs': [],
                'initial_upload_id': '',
                'initial_fixlist_id': '',
                'initial_selected_lines': DEFAULT_ANALYZER_FIXLIST_TEMPLATE,
                'initial_response_text': '',
                'is_superuser': False,
                'snippets_json': mark_safe('[]'),
                'shared_tag_snippets_json': mark_safe('[]'),
                'speeches_json': mark_safe('[]'),
                'shared_tag_speeches_json': mark_safe('[]'),
                # A guest has no username, so there is no per-helper upload link
                # and the {UPLOADLINK_HELPER*} placeholders stay literal for them.
                'upload_link_helper_base': '',
                'upload_link_general': request.build_absolute_uri(reverse('upload_log')),
                'fixlist_template': DEFAULT_ANALYZER_FIXLIST_TEMPLATE,
            },
        )

    uploads = get_action_scoped_uploads(request.user).live().defer('content')[:200]
    requested_upload_id = (request.GET.get('upload_id') or '').strip()
    # A log the viewer may not see is not opened (rule_sets.visible_uploads).
    if requested_upload_id and not visible_uploads(request.user).filter(upload_id=requested_upload_id).exists():
        requested_upload_id = ''
    initial_upload_id = requested_upload_id if requested_upload_id else ''
    # Inside the page's <script>: other helpers' shared snippets and speeches must not close it (</script>).
    snippets_json = script_json(analyzer_snippets_for(request.user))
    shared_tag_snippets_json = script_json(shared_tag_snippets_for(request.user))
    speeches_json = script_json(analyzer_speeches_for(request.user))
    shared_tag_speeches_json = script_json(shared_tag_speeches_for(request.user))
    # Bases for the {UPLOADLINK_*} speech placeholders. The per-user link needs a
    # forum username that only the browser knows, so the client appends ?u=.
    upload_link_helper_base = request.build_absolute_uri(
        reverse('upload_log_for_helper', args=[request.user.username])
    )
    upload_link_general = request.build_absolute_uri(reverse('upload_log'))
    fixlist_template = effective_analyzer_fixlist_template(request.user)

    # Editing an existing fixlist from the analyzer: preload its content into the fixlist
    # panel and its response into the response panel and, absent an explicit upload_id,
    # auto-load its source log for re-analysis. Seeding the response is load-bearing:
    # the save posts whatever the panel holds, so an unseeded panel would wipe it.
    initial_fixlist_id = ''
    initial_selected_lines = fixlist_template
    # The fixlist panel falls back to the user's template; the response has no
    # template and simply starts empty.
    initial_response_text = ''
    # Lets the analyzer turn the concrete share link in a reloaded response back
    # into {FIXLISTLINK} when part of it is captured as a speech.
    fixlist_share_url = ''
    requested_fixlist_id = (request.GET.get('fixlist_id') or '').strip()
    if requested_fixlist_id.isdigit():
        editing_fixlist = Fixlist.objects.filter(
            pk=int(requested_fixlist_id),
            owner=request.user,
            deleted_at__isnull=True,
        ).select_related('source_uploaded_log').first()
        if editing_fixlist is not None:
            initial_fixlist_id = str(editing_fixlist.pk)
            initial_selected_lines = editing_fixlist.content
            initial_response_text = editing_fixlist.response
            fixlist_share_url = request.build_absolute_uri(f'/share/{editing_fixlist.share_token}/')
            source = editing_fixlist.source_uploaded_log
            if not initial_upload_id and source and can_see_upload(request.user, source):
                initial_upload_id = editing_fixlist.source_uploaded_log.upload_id

    return render(
        request,
        'log_analyzer.html',
        {
            'uploaded_logs': uploads,
            'initial_upload_id': initial_upload_id,
            'initial_fixlist_id': initial_fixlist_id,
            'initial_selected_lines': initial_selected_lines,
            'initial_response_text': initial_response_text,
            'fixlist_share_url': fixlist_share_url,
            'is_superuser': request.user.is_superuser,
            'snippets_json': snippets_json,
            'shared_tag_snippets_json': shared_tag_snippets_json,
            'speeches_json': speeches_json,
            'shared_tag_speeches_json': shared_tag_speeches_json,
            'upload_link_helper_base': upload_link_helper_base,
            'upload_link_general': upload_link_general,
            'fixlist_template': fixlist_template,
            'off_rule_statuses': ' '.join(off_statuses(request.user)),
            # Lookups of correlated hashes are only offered while centralbox works.
            'centralbox_available': centralbox_is_available(),
        },
    )


def _same_text(text: str, content: str) -> bool:
    """Whether analyzer text is an upload's content. A textarea turns CRLF and
    a lone CR into LF, so line endings are compared normalized; the analysis
    splits lines the same way either way."""
    def normalized(value):
        return (value or '').replace('\r\n', '\n').replace('\r', '\n')
    return normalized(text) == normalized(content)


def _viewer_line_hits(request):
    """The `line_hits` attach_rule_tags gets: none for a helper training with
    their own rules (the team's line-matching tags would label lines for them),
    else None, matching the current line tags."""
    return {} if is_rule_restricted(request.user) else None


@guest_or_login_required
@require_http_methods(["POST"])
def analyze_log_api(request):
    """Analyze pasted FRST log content and return line-level classifications."""
    payload, error = PayloadValidator.json_object(request)
    if error:
        return error

    log_text = payload.get('log', '')
    if not isinstance(log_text, str):
        return PayloadValidator.error_response('Field "log" must be a string.')
    upload_id = payload.get('upload_id', '')
    if upload_id is None:
        upload_id = ''
    if not isinstance(upload_id, str):
        return PayloadValidator.error_response('Field "upload_id" must be a string when provided.')
    upload_id = upload_id.strip()

    if is_guest_request(request):
        viewer_key = SHARED_RULE_SET_KEY
    else:
        # Without the statuses the viewer turned off: a key of its own, so
        # neither the shared analysis nor the counts below are touched.
        viewer_key = resolve_viewer_rule_set_key(request.user)

    uploaded_log = None
    if upload_id and not is_guest_request(request):
        # Cache row is per-(upload, rule_set_key), so populating it for an
        # arbitrary viewer's key can't step on the recipient's row. Look the
        # upload up by id directly rather than via the updatable-uploads
        # filter — otherwise viewers who aren't the assigned recipient never
        # get a cache row of their own and re-pay the full analysis cost on
        # every visit. Read access to the cached payload is already permitted
        # for any authenticated user by uploaded_log_cached_analysis_api
        # (only for logs they may see: rule_sets.visible_uploads).
        uploaded_log = visible_uploads(request.user).filter(
            upload_id=upload_id, deleted_at__isnull=True,
        ).first()
    # The text may have been edited in the analyzer. Only the upload's own text
    # uses its stored log type (rules are scoped by it; edited text gets the
    # detected type) and is cached as the upload's analysis.
    is_upload_text = uploaded_log is not None and _same_text(log_text, uploaded_log.content)
    analysis = analyze_log_text(log_text, viewer_key, uploaded_log.log_type if is_upload_text else None)
    if is_upload_text:
        try:
            store_cached_analysis(uploaded_log, viewer_key, analysis)
            # count_* on the upload reflects the assigned recipient's view.
            # Only update it when this viewer's ruleset matches the
            # upload's effective ruleset AND the viewer is the recipient
            # (or the upload is unassigned). Otherwise an uninvolved
            # viewer would overwrite the recipient's listing stats.
            if (
                viewer_key == resolve_effective_rule_set_key(uploaded_log)
                and get_action_scoped_uploads(request.user).filter(pk=uploaded_log.pk).exists()
            ):
                uploaded_log.apply_analysis_summary(analysis.get('summary', {}))
                uploaded_log.save(update_fields=UploadedLog.analysis_stat_update_fields())
        except Exception:
            logger.exception('Failed to refresh cached analysis for upload_id=%s', upload_id)
    # After the cache write: tags and the {ACCOUNT_ADVICE} sections are made
    # per request, never cached.
    return JsonResponse(
        attach_account_advice(attach_fact_info(attach_rule_tags(analysis, _viewer_line_hits(request)))),
        json_dumps_params=ANALYSIS_JSON_PARAMS,
    )


@deny_guests
@login_required
@require_http_methods(["GET"])
def uploaded_log_cached_analysis_api(request, upload_id):
    """Return the most recent cached analyzer payload for an upload, if any.

    Lets the analyzer page render verdicts instantly while a background re-scan
    runs. Marks the cache as missing when the upload's content has changed since
    the cache was written, so callers never display verdicts for different text.
    """
    uploaded_log = get_object_or_404(
        visible_uploads(request.user),
        upload_id=upload_id,
        deleted_at__isnull=True,
    )
    viewer_key = resolve_viewer_rule_set_key(request.user)
    # A payload written by an older analyzer has a shape the page no longer reads;
    # the page re-analyses anyway, and that run replaces the cache.
    payload = get_fresh_cached_analysis(uploaded_log, viewer_key)
    if payload is None:
        return JsonResponse({'has_cache': False, 'payload': None, 'source_content_hash': None})
    return JsonResponse({
        'has_cache': True,
        'payload': attach_account_advice(attach_fact_info(attach_rule_tags(payload, _viewer_line_hits(request)))),
        'source_content_hash': uploaded_log.content_hash,
    }, json_dumps_params=ANALYSIS_JSON_PARAMS)


def _optional_log_type(payload: dict) -> str | None:
    """The open log's type from an analyzer payload (`log_type`), or None.

    Rules are scoped by log type; an absent or malformed value means no log
    context, where every rule applies.
    """
    value = payload.get('log_type')
    if not isinstance(value, str):
        return None
    value = value.strip()
    if not value or not LOG_TYPE_NAME_RE.match(value):
        return None
    # Only defined types: each type gets its own cached rule buckets, so a
    # client-chosen name must not add entries. An undefined name is no context.
    return value if value in known_log_type_names() else None


@guest_or_login_required
@require_http_methods(["POST"])
def analyze_line_details_api(request):
    """Inspect a single line and return parsed metadata plus matching rule details."""
    payload, error = PayloadValidator.json_object(request)
    if error:
        return error

    line = payload.get('line', '')
    requested_status = payload.get('status', ClassificationRule.STATUS_UNKNOWN)
    log_type = _optional_log_type(payload)

    if not isinstance(line, str):
        return PayloadValidator.error_response('Field "line" must be a string.')
    if not isinstance(requested_status, str):
        return PayloadValidator.error_response('Field "status" must be a string.')

    line = line.strip()
    requested_status = requested_status.strip() or ClassificationRule.STATUS_UNKNOWN

    if not line:
        return JsonResponse({'error': 'Field "line" cannot be empty.'}, status=400)
    if requested_status not in VALID_STATUSES:
        requested_status = ClassificationRule.STATUS_UNKNOWN
    # The block the line is in (Spor: its item line and indented lines), as
    # the analyzer laid it out.
    block_lines = payload.get('block_lines')
    if not (
        isinstance(block_lines, list) and 0 < len(block_lines) <= MAX_BLOCK_LINES
        and all(isinstance(value, str) for value in block_lines)
        and sum(len(value) for value in block_lines) <= MAX_BLOCK_CHARS
        and line in [value.strip() for value in block_lines]
    ):
        block_lines = None
    else:
        block_lines = [value.strip() for value in block_lines if value.strip()]
    # Whether the analysis read a Spor entry from the block (payload
    # block_entry_type): only then is the line's rule the block's parsed rule.
    block_entry = payload.get('block_entry', True) is not False

    actor_label = 'guest' if is_guest_request(request) else request.user.username
    parsed_rule = parse_rule_for_line(
        line,
        requested_status,
        f'analyzer-inspect:{actor_label}',
        log_type=log_type,
        block_text='\n'.join(block_lines) if block_lines and block_entry else None,
    )
    # The viewer's own rule set, as their analysis used (guests: shared).
    inspection = inspect_line_matches(
        line, rule_set_key=resolve_viewer_rule_set_key(request.user),
        log_type=log_type, block_lines=block_lines, block_entry=block_entry,
    )
    attach_tags_to_matches(
        inspection.get('matches'), inspection.get('shadowed_matches'), inspection.get('alert_matches'),
    )

    return JsonResponse(
        {
            'line': line,
            'parsed_rule': parsed_rule,
            'inspection': inspection,
        }
    )


@deny_guests
@login_required
@require_http_methods(["POST"])
def preview_pending_rule_changes_api(request):
    """Preview optional rule persistence before creating a fixlist."""
    payload, error = PayloadValidator.json_object(request)
    if error:
        return error

    pending_changes = payload.get('pending_changes', [])
    normalized_changes, invalid_changes = _normalize_pending_changes(pending_changes)
    if pending_changes is not None and not isinstance(pending_changes, list):
        return PayloadValidator.error_response('Field "pending_changes" must be a list.')

    preview = _build_pending_rule_preview(
        normalized_changes, request.user.username, request.user, log_type=_optional_log_type(payload),
    )
    preview['invalid_changes'] = invalid_changes
    return JsonResponse(preview)


@deny_guests
@login_required
@require_http_methods(["POST"])
def persist_pending_rule_changes_api(request):
    """Persist selected pending analyzer changes as classification rules immediately."""
    payload, error = PayloadValidator.json_object(request)
    if error:
        return error

    pending_changes = payload.get('pending_changes', [])
    selected_ids = payload.get('selected_rule_change_ids', [])
    conflict_resolutions = payload.get('conflict_resolutions', [])

    if pending_changes is not None and not isinstance(pending_changes, list):
        return PayloadValidator.error_response('Field "pending_changes" must be a list.')
    if selected_ids is not None and not isinstance(selected_ids, list):
        return PayloadValidator.error_response('Field "selected_rule_change_ids" must be a list.')
    if conflict_resolutions is not None and not isinstance(conflict_resolutions, list):
        return PayloadValidator.error_response('Field "conflict_resolutions" must be a list.')

    result = _persist_selected_pending_rules(
        raw_pending_changes=pending_changes,
        raw_selected_ids=selected_ids,
        raw_conflict_resolutions=conflict_resolutions,
        username=request.user.username,
        source_prefix='analyzer-persist',
        owner=request.user,
        log_type=_optional_log_type(payload),
    )

    from ..rule_sets import invalidate_for_rule_owner
    invalidate_for_rule_owner(request.user)

    return JsonResponse({'ok': True, **result})


@guest_or_login_required
@require_http_methods(["POST"])
def update_analyzed_line_status_api(request):
    """Validate a status override payload without persisting it to the database."""
    payload, error = PayloadValidator.json_object(request)
    if error:
        return error

    line = payload.get('line', '')
    status = payload.get('status', '')
    current_status = payload.get('current_status', '')

    if not isinstance(line, str):
        return PayloadValidator.error_response('Field "line" must be a string.')
    if not isinstance(status, str):
        return PayloadValidator.error_response('Field "status" must be a string.')
    if current_status and not isinstance(current_status, str):
        return PayloadValidator.error_response('Field "current_status" must be a string when provided.')

    line = line.strip()
    status = status.strip()
    current_status = current_status.strip()

    if not line:
        return JsonResponse({'error': 'Field "line" cannot be empty.'}, status=400)
    if status not in VALID_STATUSES:
        return JsonResponse({'error': f'Invalid status: {status}'}, status=400)
    if current_status == ClassificationRule.STATUS_INFO:
        return JsonResponse({'error': 'Informational lines cannot be edited.'}, status=400)
    if current_status == ClassificationRule.STATUS_ALERT:
        return JsonResponse({'error': 'Alert lines cannot be edited.'}, status=400)
    if status == ClassificationRule.STATUS_INFO:
        return JsonResponse({'error': 'Setting informational status from analyzer is not allowed.'}, status=400)
    if status == ClassificationRule.STATUS_ALERT:
        return JsonResponse({'error': 'Setting alert status from analyzer is not allowed.'}, status=400)

    actor_label = 'guest' if is_guest_request(request) else request.user.username
    source_name = f'analyzer-ui:{actor_label}'
    parsed = parse_rule_line(line, status=status, source_name=source_name)
    if not parsed:
        return JsonResponse({'error': 'Unable to parse line into a classification rule.'}, status=400)

    return JsonResponse(
        {
            'persisted': False,
            'status': parsed['status'],
            'match_type': parsed['match_type'],
            'source_text': parsed['source_text'],
        }
    )


_EDGE_CRXID_RE = re.compile(r'^[a-p]{32}$')
_EDGE_API_TEMPLATE = 'https://microsoftedge.microsoft.com/addons/getproductdetailsbycrxid/{crxid}'
# Edge's SPA accepts any non-empty slug as long as the trailing crxid matches a
# real Edge-store extension; '_' avoids the need to parse the API response.
_EDGE_DETAIL_TEMPLATE = 'https://microsoftedge.microsoft.com/addons/detail/_/{crxid}'
# Sideloaded-Chrome-extension fallback — many extensions in Edge logs were
# originally installed from Chrome Web Store and aren't on the Edge store at
# all, so an Edge 404 is more usefully redirected here than to a generic page.
_CHROME_STORE_DETAIL_TEMPLATE = 'https://chromewebstore.google.com/detail/{crxid}'


@guest_or_login_required
@require_http_methods(["GET"])
def edge_addon_redirect_view(request, crxid):
    """Probe the Edge Add-ons API for `crxid` and redirect to its detail page.

    On Edge-API 404 (extension was sideloaded from Chrome Web Store) or any
    upstream failure, falls back to the Chrome Web Store detail page so the
    user lands on the most likely source rather than a generic landing page.
    """
    if not _EDGE_CRXID_RE.match(crxid):
        return HttpResponseBadRequest('invalid crxid')

    api_url = _EDGE_API_TEMPLATE.format(crxid=crxid)
    req = urllib.request.Request(api_url, headers={'User-Agent': 'FenrisHub'})
    try:
        with urllib.request.urlopen(req, timeout=5) as response:
            if 200 <= response.status < 300:
                return HttpResponseRedirect(_EDGE_DETAIL_TEMPLATE.format(crxid=crxid))
            logger.warning('Edge addon probe for %s: unexpected status %s', crxid, response.status)
    except urllib.error.HTTPError as exc:
        if exc.code != 404:
            logger.warning('Edge addon probe for %s: HTTPError %s', crxid, exc.code)
    except (urllib.error.URLError, TimeoutError) as exc:
        logger.warning('Edge addon probe for %s failed: %r', crxid, exc)

    return HttpResponseRedirect(_CHROME_STORE_DETAIL_TEMPLATE.format(crxid=crxid))


# Firefox add-on IDs as AMO accepts them: a {GUID} or an email-like name@domain.
_FIREFOX_ADDON_ID_RE = re.compile(r'^(?:\{[0-9A-Fa-f-]{36}\}|[A-Za-z0-9._+-]*@[A-Za-z0-9._-]+)$')
# The AMO API takes a GUID (as well as a slug or numeric id) and returns the listing's slug and url.
_AMO_API_TEMPLATE = 'https://addons.mozilla.org/api/v5/addons/addon/{addon_id}/'
# extensionchecker and extensionsecurity cannot look up a Firefox add-on by its ID: they need the
# store URL (extensionchecker scans it on load) or the AMO slug (extensionsecurity report page,
# which offers a scan when the add-on was not analyzed yet).
_FIREFOX_ADDON_TARGETS = {
    'amo': lambda listing: listing['url'],
    'extensionchecker': lambda listing: (
        'https://app.extensionchecker.org/results?extensionUrl='
        + urllib.parse.quote(listing['url'], safe='')
    ),
    'extensionsecurity': lambda listing: (
        'https://extensionsecurity.io/report/firefox/' + urllib.parse.quote(listing['slug'], safe='')
    ),
}


def _firefox_addon_message(addon_id, message, status):
    search_url = 'https://www.google.com/search?q=' + urllib.parse.quote(addon_id, safe='')
    body = (
        '<!DOCTYPE html><html><head><meta charset="utf-8"><title>Firefox add-on lookup</title></head>'
        f'<body style="font-family: sans-serif; font-size: 12px;"><p>{escape(message)}</p>'
        f'<p><a href="{escape(search_url)}">Search the web for {escape(addon_id)}</a></p></body></html>'
    )
    return HttpResponse(body, status=status)


@guest_or_login_required
@require_http_methods(["GET"])
def firefox_addon_redirect_view(request, addon_id):
    """Resolve a Firefox add-on ID through the AMO API and redirect to a store or checker page.

    `to` picks the target: amo (default), extensionchecker or extensionsecurity. An add-on that
    is not on addons.mozilla.org (removed or never listed) gets a 404 page saying so.
    """
    if not _FIREFOX_ADDON_ID_RE.match(addon_id):
        return HttpResponseBadRequest('invalid add-on id')
    target = _FIREFOX_ADDON_TARGETS.get(request.GET.get('to', 'amo'))
    if target is None:
        return HttpResponseBadRequest('unknown target')

    api_url = _AMO_API_TEMPLATE.format(addon_id=urllib.parse.quote(addon_id, safe=''))
    req = urllib.request.Request(api_url, headers={'User-Agent': 'FenrisHub'})
    try:
        with urllib.request.urlopen(req, timeout=5) as response:
            listing = json.loads(response.read().decode('utf-8'))
        if isinstance(listing, dict) and listing.get('url') and listing.get('slug'):
            return HttpResponseRedirect(target(listing))
        logger.warning('AMO lookup for %s: response without url/slug', addon_id)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return _firefox_addon_message(
                addon_id,
                f'{addon_id} is not listed on addons.mozilla.org (removed, or never listed there), '
                'so the store and the extension checkers cannot look it up.',
                404,
            )
        logger.warning('AMO lookup for %s: HTTPError %s', addon_id, exc.code)
    except (urllib.error.URLError, TimeoutError, ValueError) as exc:
        logger.warning('AMO lookup for %s failed: %r', addon_id, exc)

    return _firefox_addon_message(
        addon_id, f'addons.mozilla.org could not be asked about {addon_id} right now.', 502,
    )
