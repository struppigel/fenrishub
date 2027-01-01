"""
Uploaded log management views.

Handles: uploading logs, viewing, diffing, merging, trashing, restoring, and managing uploaded logs.
"""

import difflib
import logging
from django.shortcuts import render, redirect, get_object_or_404
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.views.decorators.http import require_http_methods
from django.core.paginator import Paginator
from django.http import HttpResponse, JsonResponse
from django.urls import reverse
from django.db.models import Count, Q
from django.db.models.functions import Substr
from django.db import IntegrityError, transaction
from django.utils import timezone
from urllib.parse import urlencode

from .. import trash
from ..analyzer import parsed_lines
from ..fact_service import logs_with_facts, unanalyzed_filter
from ..file_hashes import HASH_LOG_TYPES
from ..log_types import LOG_TYPE_FRST_AND_ADDITION, LOG_TYPE_SPOR, is_analyzed_log_type
from ..forms import UploadedLogForm
from ..forum_names import distinct_names_of, name_key, name_q, spelled_as
from ..log_converters import convert_log_to_response
from ..log_highlighting import (
    HighlightResult, Stat, apply_analysis_statuses, highlight_log, line_reasons, render_highlighted_html,
)
from ..case_correlations import (
    SCOPE_CASE, SCOPE_USER, SYSTEM_DIFFERENT, SYSTEM_SIGNAL_CHARS, SYSTEM_UNKNOWN, correlation_scope_key,
    correlations_for_upload, related_upload_ids, same_machine_logs, system_verdicts,
)
from ..machine_signals import KIND_COMPUTER, KIND_PROFILE, extract_signals, system_reason
from ..models import (
    LOG_TYPE_UNKNOWN, CorrelationCache, Fact, InfectionCaseLog, RuleTag, UploadedLog, detect_log_type,
)
from ..status_types import STATUS_PAINT
from ..permissions import (
    user_can_delete_uploaded_log, user_can_rename_uploaded_log, user_can_restore_uploaded_log,
)
from ..rule_sets import (
    counts_visible_to, is_rule_restricted, off_statuses, resolve_effective_rule_set_key, resolve_user_rule_set_key,
    resolve_viewer_rule_set_key, rule_set_label, with_off_statuses,
    visible_uploads,
)
from ..tagging import (
    attach_rule_tags, cached_line_hits, found_tags_by_upload, logs_with_tags, tags_for_listing,
)
from ..username_merge import rename_logs
from ..upload_utils import (
    execute_merge, schedule_analysis_stats_recalc, get_fresh_cached_analysis, schedule_cached_analysis_refresh,
    schedule_view_rescan,
)
from .. import centralbox_auto, spam_filter
from .centralbox import (
    add_hash_summary, add_self_hash_badges, add_self_link_context, page_correlation_context, page_hash_context,
    page_reverse_correlation_context,
)
from .guest import deny_guests
from .speeches import account_reply_for
from .upload_actions import (
    handle_delete_action, handle_assign_to_me_action, handle_unassign_to_general_action,
    handle_copy_to_me_action, handle_delete_selected_action, handle_merge_action,
    handle_confirm_merge_action, handle_mergealyze_action, handle_confirm_mergealyze_action,
    handle_rescan_stats_selected_action, handle_restore_selected_action,
    handle_delete_permanent_selected_action,
    _flash, assign_upload, restore_upload, trash_upload, unassign_upload,
)
from .utils import (
    _anonymous_upload_limit, _consume_anonymous_upload_slot, _resolve_upload_recipient_username,
    get_action_scoped_uploads, get_client_ip, safe_log_filename, collect_selected_ids,
    redirect_preserving_filters, default_upload_channel, non_empty_params,
)


logger = logging.getLogger(__name__)


@require_http_methods(["GET", "POST"])
def upload_log_view(request, helper_username=None):
    """Public upload endpoint for text logs."""
    uploaded_log_id = None
    uploaded_original_filename = None
    upload_limit, upload_window_seconds = _anonymous_upload_limit()
    recipient_user, invalid_helper_username = _resolve_upload_recipient_username(helper_username)

    if request.method == 'POST':
        form = UploadedLogForm(request.POST, request.FILES)
        try:
            if not request.user.is_authenticated:
                client_ip = get_client_ip(request)
                if not _consume_anonymous_upload_slot(client_ip):
                    minutes = max(1, (upload_window_seconds + 59) // 60)
                    form.add_error(
                        None,
                        (
                            f'Anonymous upload rate limit reached: {upload_limit} upload(s) '
                            f'per {minutes} minute(s). Please wait and try again.'
                        ),
                    )
                    return render(
                        request,
                        'upload_log.html',
                        {
                            'form': form,
                            'uploaded_log_id': uploaded_log_id,
                            'uploaded_original_filename': uploaded_original_filename,
                        },
                    )

            if form.is_valid():
                log_file = form.cleaned_data.get('log_file')
                if log_file:
                    filename = log_file.name
                    content = getattr(log_file, 'decoded_content', '')
                    detected_encoding = getattr(log_file, 'detected_encoding', '')
                else:
                    filename = 'pasted.txt'
                    content = form.cleaned_data['log_text']
                    detected_encoding = ''
                if '\x00' in content:
                    logger.warning(
                        'NUL bytes detected in upload content; stripping before persist (filename=%r, helper=%r, ip=%s)',
                        filename,
                        helper_username,
                        get_client_ip(request),
                    )
                    content = content.replace('\x00', '')
                forum_username = form.cleaned_data['forum_username']

                def create_log(**extra):
                    return UploadedLog.objects.create(
                        forum_username=forum_username,
                        original_filename=filename,
                        content=content,
                        recipient_user=recipient_user,
                        detected_encoding=detected_encoding,
                        **extra,
                    )

                created_log = None
                if request.user.is_authenticated:
                    created_log = create_log(uploaded_logged_in=True)
                    created_log.recalculate_log_type()
                else:
                    # Anonymous uploads go through the spam filter; a match is
                    # saved straight into the trash (so no case auto-assignment
                    # or stats row) and never analyzed. The uploader sees the
                    # usual success either way.
                    log_type = detect_log_type(content)
                    spam_rule = spam_filter.match_rule(
                        content=content, forum_username=forum_username,
                        original_filename=filename, log_type=log_type,
                    )
                    if spam_rule is not None:
                        try:
                            # Its own transaction: should the rule be deleted
                            # meanwhile, the foreign keys fail at the commit
                            # and the upload is kept as a normal one.
                            with transaction.atomic():
                                created_log = create_log(
                                    log_type=log_type, deleted_at=timezone.now(), is_spam=True, spam_rule=spam_rule,
                                )
                                spam_filter.record_hit(spam_rule, created_log, 'upload')
                        except IntegrityError:
                            logger.warning('Spam rule %s vanished while filtering an upload; kept it', spam_rule.pk)
                            created_log = None
                        else:
                            logger.info(
                                'Spam filter trashed upload %s (rule %s, ip=%s)',
                                created_log.upload_id, spam_rule.pk, get_client_ip(request),
                            )
                    if created_log is None:
                        created_log = create_log(log_type=log_type)
                created_log.recalculate_scan_date()
                if not created_log.is_spam:
                    schedule_analysis_stats_recalc(created_log)
                request.session['upload_success_id'] = created_log.upload_id
                request.session['upload_success_filename'] = created_log.original_filename
                request.session['upload_success_channel'] = recipient_user.username if recipient_user else 'general'
                if helper_username and invalid_helper_username:
                    messages.warning(
                        request,
                        f'Could not find helper "{invalid_helper_username}". Upload was saved to the general channel.',
                    )
                if helper_username:
                    return redirect('upload_log_for_helper', helper_username=helper_username)
                return redirect('upload_log')
        except Exception:
            raw_file = request.FILES.get('log_file')
            logger.exception(
                (
                    'Unhandled exception in upload_log_view '
                    '(helper=%r, invalid_helper=%r, auth=%s, user_id=%r, ip=%s, '
                    'filename=%r, content_type=%r, file_size=%r, post_keys=%s)'
                ),
                helper_username,
                invalid_helper_username,
                request.user.is_authenticated,
                getattr(request.user, 'id', None),
                get_client_ip(request),
                getattr(raw_file, 'name', None),
                getattr(raw_file, 'content_type', None),
                getattr(raw_file, 'size', None),
                sorted(request.POST.keys()),
            )
            raise
    else:
        prefill = request.GET.get('u', '')
        form = UploadedLogForm(initial={'forum_username': prefill} if prefill else None)

    uploaded_log_id = request.session.pop('upload_success_id', None)
    uploaded_original_filename = request.session.pop('upload_success_filename', None)
    uploaded_channel = request.session.pop('upload_success_channel', None)

    return render(
        request,
        'upload_log.html',
        {
            'form': form,
            'uploaded_log_id': uploaded_log_id,
            'uploaded_original_filename': uploaded_original_filename,
            'uploaded_channel': uploaded_channel,
            'target_helper': recipient_user,
            'invalid_helper_username': invalid_helper_username,
        },
    )


@login_required
@require_http_methods(["GET", "POST"])
def uploaded_logs_view(request):
    """List uploaded logs for authenticated users and support merge/delete actions."""
    action_scope_uploads = get_action_scoped_uploads(request.user)

    if request.method == 'POST':
        action = request.POST.get('action', '')

        selected_ids = collect_selected_ids(request.POST, 'selected_upload_ids')

        # Dispatch to action handlers
        upload_id = request.POST.get('upload_id', '').strip()
        
        if action == 'delete':
            return handle_delete_action(request, upload_id, action_scope_uploads)
        elif action == 'assign_to_me':
            return handle_assign_to_me_action(request, upload_id, action_scope_uploads)
        elif action == 'unassign_to_general':
            return handle_unassign_to_general_action(request, upload_id, action_scope_uploads)
        elif action == 'copy_to_me':
            return handle_copy_to_me_action(request, upload_id, action_scope_uploads)
        elif action == 'delete_selected':
            return handle_delete_selected_action(request, selected_ids, action_scope_uploads)
        elif action == 'merge':
            return handle_merge_action(request, selected_ids, action_scope_uploads)
        elif action == 'confirm_merge':
            return handle_confirm_merge_action(request, selected_ids, action_scope_uploads)
        elif action == 'mergealyze':
            return handle_mergealyze_action(request, selected_ids, action_scope_uploads)
        elif action == 'confirm_mergealyze':
            return handle_confirm_mergealyze_action(request, selected_ids, action_scope_uploads)
        elif action == 'rescan_selected':
            return handle_rescan_stats_selected_action(request, selected_ids, action_scope_uploads)
        else:
            messages.error(request, 'Invalid action.')
            return redirect('uploaded_logs')

    listing_context = _build_uploads_listing_context(request, deleted=False)
    page_obj = listing_context['page_obj']

    trash_count = UploadedLog.objects.filter(
        recipient_user=request.user, deleted_at__isnull=False,
    ).count()
    # Only flag a hash as duplicate when multiple uploads share BOTH the hash
    # and the same recipient_user — same hash assigned to different helpers
    # isn't really a duplicate from any one helper's perspective.
    page_content_hashes = {
        uploaded_log.content_hash
        for uploaded_log in page_obj.object_list
        if uploaded_log.content_hash
    }
    duplicate_keys = set()
    if page_content_hashes:
        duplicate_keys = set(
            UploadedLog.objects
            .live().filter(content_hash__in=page_content_hashes)
            .values('content_hash', 'recipient_user_id')
            .annotate(cnt=Count('id'))
            .filter(cnt__gt=1)
            .values_list('content_hash', 'recipient_user_id')
        )
    for uploaded_log in page_obj.object_list:
        uploaded_log.is_hash_duplicate = (
            bool(uploaded_log.content_hash)
            and (uploaded_log.content_hash, uploaded_log.recipient_user_id) in duplicate_keys
        )
    helper_upload_url = request.build_absolute_uri(reverse('upload_log_for_helper', args=[request.user.username]))
    general_upload_url = request.build_absolute_uri(reverse('upload_log'))
    return render(request, 'uploaded_logs.html', {
        **listing_context,
        'trash_count': trash_count,
        'helper_upload_url': helper_upload_url,
        'general_upload_url': general_upload_url,
        'is_trash': False,
        'submit_url_name': 'uploaded_logs',
        'selection_storage_key': 'fenrishub_selected_upload_ids',
    })


def filter_uploads_by_text(uploads, search_query):
    """Narrow `uploads` to rows whose id, poster, helper or filename contains the query."""
    return uploads.filter(
        Q(upload_id__icontains=search_query)
        | Q(forum_username__icontains=search_query)
        | Q(recipient_user__username__icontains=search_query)
        | Q(original_filename__icontains=search_query)
    )


def _build_uploads_listing_context(request, *, deleted: bool) -> dict:
    """Build shared listing context (filters/search/pagination) for uploads pages.

    Used by both the live uploads view and the trash view. Reads `q`, `u`,
    `type`, `channel`, and `page` from request.GET; flips between active and
    trashed records via the `deleted` keyword. The returned dict is suitable for
    direct splatting into a render() context.

    The `channel` filter selects which assignment scope is shown:
    `mine` (default, own channel), `all`, `unassigned` (general channel), or a
    specific helper username. Reserved values win over a same-named helper.
    A restricted helper (rule_sets.visible_uploads) always gets `mine`.

    The `type` filter narrows to one log type; empty (the default) means all.

    The search text `q` also names a rule tag: when it equals a tag's name
    (ignoring case), logs whose cached analysis under the viewer's rule set
    contains that tag match too; see tagging.logs_with_tags. It names a fact
    the same way: logs whose last analysis found that fact match too; see
    fact_service.logs_with_facts.
    """
    username_filter = request.GET.get('u', '').strip()
    search_query = request.GET.get('q', '').strip()

    deleted_filter = {'deleted_at__isnull': not deleted}
    restricted = is_rule_restricted(request.user)
    # Everything a channel can show: all logs, or a restricted helper's own.
    scope = visible_uploads(request.user)

    # Types present anywhere in the current (active/trash) scope, not just the
    # selected channel, so switching channels keeps the chosen type available.
    # Unknown is always offered, even when no such log exists yet.
    present_log_types = set(
        scope.filter(**deleted_filter)
        .values_list('log_type', flat=True)
        .distinct()
    )
    present_log_types.add(LOG_TYPE_UNKNOWN)
    all_log_types = sorted(present_log_types, key=lambda name: (name == LOG_TYPE_UNKNOWN, name.lower()))

    log_type_filter = request.GET.get('type', '').strip()
    if log_type_filter not in present_log_types:
        log_type_filter = ''

    # Helpers with at least one log in the current (active/trash) scope, excluding
    # the current user since `mine` already covers them. Drives the dropdown options.
    channel_users = [] if restricted else list(
        UploadedLog.objects.filter(recipient_user__isnull=False, **deleted_filter)
        .exclude(recipient_user=request.user)
        .values_list('recipient_user__username', flat=True)
        .distinct()
        .order_by('recipient_user__username')
    )

    # No channel chosen: the profile decides ('mine' unless "all channels by default").
    default_channel = 'mine' if restricted else default_upload_channel(request.user)
    channel = request.GET.get('channel', '').strip() or default_channel
    if restricted:
        channel = 'mine'
        list_visible_uploads = scope
    elif channel.lower() == 'all':
        channel = 'all'
        list_visible_uploads = UploadedLog.objects.all()
    elif channel.lower() == 'unassigned':
        channel = 'unassigned'
        list_visible_uploads = UploadedLog.objects.filter(recipient_user__isnull=True)
    elif channel.lower() == 'mine':
        channel = 'mine'
        list_visible_uploads = UploadedLog.objects.filter(recipient_user=request.user)
    elif channel in channel_users:
        list_visible_uploads = UploadedLog.objects.filter(recipient_user__username=channel)
    else:
        channel = 'mine'
        list_visible_uploads = UploadedLog.objects.filter(recipient_user=request.user)

    uploads = (
        list_visible_uploads.filter(**deleted_filter)
        .select_related('recipient_user', 'recipient_user__fenris_profile', 'spam_rule')
        .defer('content')
    )
    # Trash only: `spam=1` lists just the logs the spam filter trashed.
    spam_only = deleted and request.GET.get('spam') == '1'
    if spam_only:
        uploads = uploads.filter(is_spam=True)
    if username_filter:
        uploads = uploads.filter(name_q('forum_username', username_filter))
    if log_type_filter:
        uploads = uploads.filter(log_type=log_type_filter)
    rule_set_key = resolve_viewer_rule_set_key(request.user)
    tag_unanalyzed_count = 0
    tag = fact = None
    if search_query:
        text_matches = filter_uploads_by_text(uploads, search_query)
        tag = RuleTag.objects.filter(name__iexact=search_query).first()
        fact = Fact.objects.filter(name__iexact=search_query).first()
        if tag is None and fact is None:
            uploads = text_matches
        else:
            named = Q(pk__in=text_matches.values('pk'))
            if tag is not None:
                tagged_pks, tag_unanalyzed_count = logs_with_tags([tag.pk], rule_set_key, uploads)
                named |= Q(pk__in=tagged_pks)
            if fact is not None:
                # Over the same logs as the tag search: the same unanalyzed count.
                fact_pks, tag_unanalyzed_count = logs_with_facts([fact.pk], rule_set_key, uploads)
                named |= Q(pk__in=fact_pks)
            uploads = uploads.filter(named)
    if deleted:
        uploads = uploads.order_by('-deleted_at')

    page_obj = Paginator(uploads, 6).get_page(request.GET.get('page'))
    # The tags found in each listed log, under the viewer's rule set like the tag search.
    tags_by_upload = found_tags_by_upload([log.pk for log in page_obj.object_list], rule_set_key)
    for uploaded_log in page_obj.object_list:
        uploaded_log.rule_tags = tags_for_listing(tags_by_upload.get(uploaded_log.pk, []))
        if deleted:
            uploaded_log.can_restore = user_can_restore_uploaded_log(request.user, uploaded_log)

    # One entry per forum user, whatever case its logs spell it in.
    all_usernames = distinct_names_of(list_visible_uploads.filter(**deleted_filter), 'forum_username')
    if username_filter:
        username_filter = spelled_as(username_filter, all_usernames)

    pagination_params = non_empty_params(
        u=username_filter,
        channel=channel if channel != default_channel else None,
        type=log_type_filter,
        q=search_query,
        spam='1' if spam_only else None,
    )

    return {
        'uploads': page_obj.object_list,
        'page_obj': page_obj,
        'username_filter': username_filter,
        'all_usernames': all_usernames,
        'channel': channel,
        'default_channel': default_channel,
        'channel_users': channel_users,
        # A restricted helper sees only their own channel: no channel choice.
        'channel_locked': restricted,
        'log_type_filter': log_type_filter,
        'all_log_types': all_log_types,
        'search_query': search_query,
        'spam_only': spam_only,
        'tag_unanalyzed_count': tag_unanalyzed_count,
        'unanalyzed_filter': unanalyzed_filter(tag is not None, fact is not None),
        'pagination_query': urlencode(pagination_params),
        # A forum name in the list links to the list filtered by it (other filters but the search kept).
        'username_link_query': urlencode(non_empty_params(
            channel=channel if channel != default_channel else None,
            type=log_type_filter,
            spam='1' if spam_only else None,
        )),
    }


# (status code, UploadedLog count field, paint class) per verdict; '?' paints as 'u'.
_FRST_STAT_FIELDS = tuple(
    (code, field_name, STATUS_PAINT.get(code, 'u'))
    for code, field_name in UploadedLog.ANALYSIS_STATUS_FIELD_MAP.items()
)


def _page_rule_set_key(uploaded_log, viewer):
    """The key of the analysis the log page shows `viewer`: the log's rule set, or
    their own in training, without the statuses they turned off."""
    base = resolve_user_rule_set_key(viewer) if is_rule_restricted(viewer) else resolve_effective_rule_set_key(uploaded_log)
    return with_off_statuses(base, viewer)


def _apply_rule_statuses(uploaded_log, highlight, viewer=None):
    """Colour a highlighted log's lines by their rule verdicts and fill the summary box.

    Only the cached analysis is read (the same rule set the uploads list
    counts use); the request never runs the analyzer. A missing or stale
    cache (e.g. written by an older analyzer) keeps the syntax colours for
    now; view_uploaded_log has it made in the background for the next page load.

    An FRST log gets the rules' title and stat boxes as always. Any other log
    type keeps its highlighter's own colours, title and stats: only lines it
    left unmarked take a rule verdict, and the rules are named in the summary
    title only when they flagged a line.

    A `viewer` training with their own rules (rule_sets.is_rule_restricted)
    sees their own rule set's verdicts on every log, and stat boxes counted
    from that analysis, never the recipient's. A viewer who turned rule
    statuses off sees an analysis without them, counted the same way.

    Returns the analysis that was read, or None without a fresh one.
    """
    restricted = is_rule_restricted(viewer)
    turned_off = off_statuses(viewer)
    rule_set_key = _page_rule_set_key(uploaded_log, viewer)
    label = f'{rule_set_label(rule_set_key)} rules'
    if turned_off:
        label += f' without {" ".join(turned_off)}'
    payload = get_fresh_cached_analysis(uploaded_log, rule_set_key)
    if payload is not None:
        # Each line's tags, for its tooltip. No line-matching tags for a viewer
        # training with their own rules, as in the analyzer.
        try:
            attach_rule_tags(payload, {} if restricted else cached_line_hits(uploaded_log, rule_set_key, payload))
        except Exception:
            logger.exception('Attaching the line tags failed for %s', uploaded_log.upload_id)
    summary_before = len(highlight.summary)
    applied = payload is not None and apply_analysis_statuses(highlight, uploaded_log.content, payload)
    if uploaded_log.log_type not in UploadedLog.ANALYZED_LOG_TYPES:
        if len(highlight.summary) > summary_before:
            highlight.summary_title = f'{highlight.summary_title} and {label}' if highlight.summary_title else label
        return payload
    if applied:
        highlight.summary_title = label
    else:
        highlight.summary_title = f'{label} (analysis is being refreshed, reload in a moment)'
    if applied and (restricted or turned_off):
        by_field = UploadedLog.counts_from_summary(payload.get('summary'))
        counts = {code: by_field.get(field_name, 0) for code, field_name, _severity in _FRST_STAT_FIELDS}
    elif restricted:
        counts = {}
    else:
        counts = uploaded_log.status_counts(turned_off)
    highlight.stats = [
        Stat(code, str(counts.get(code, 0)), severity)
        for code, _field_name, severity in _FRST_STAT_FIELDS if code not in turned_off
    ] + highlight.stats
    return payload


# A longer log without a stored analysis is not parsed for its account advice
# while the page loads (real FRST&Addition logs are far below 1 MB, about 0.2 s).
ACCOUNT_REPLY_PARSE_CHARS = 2_000_000


def _account_reply(request, uploaded_log, analysis):
    """account_reply_for a FRST&Addition log, from its stored `analysis` or, before
    there is one (just merged), from the parsed text. None when there is nothing to copy."""
    if uploaded_log.log_type != LOG_TYPE_FRST_AND_ADDITION:
        return None
    if analysis is None and len(uploaded_log.content) > ACCOUNT_REPLY_PARSE_CHARS:
        return None
    try:
        return account_reply_for(
            request, uploaded_log,
            lambda: analysis.get('lines') if analysis is not None else parsed_lines(uploaded_log.content),
        )
    except Exception:
        logger.exception('Building the account reply failed for %s', uploaded_log.upload_id)
        return None


@login_required
@require_http_methods(["GET", "POST"])
def view_uploaded_log(request, upload_id):
    """View a single uploaded log by memorable ID."""
    uploaded_log = get_object_or_404(visible_uploads(request.user), upload_id=upload_id)

    if request.method == 'POST':
        action = request.POST.get('action', '')

        if action in ('protect', 'unprotect'):
            # Any helper may protect any log (e.g. another helper's, so it
            # survives); only who may delete it may take the protection away.
            # A log in another helper's trash stays theirs: protecting it would
            # keep it out of their "empty trash" and the automatic purge.
            if not user_can_delete_uploaded_log(request.user, uploaded_log) and (
                action == 'unprotect' or uploaded_log.deleted_at is not None
            ):
                messages.error(request, f'Only the assigned helper can change the protection of {upload_id}.')
                return redirect('view_uploaded_log', upload_id=upload_id)
            uploaded_log.is_protected = action == 'protect'
            uploaded_log.save(update_fields=['is_protected', 'updated_at'])
            state = 'protected from deletion' if uploaded_log.is_protected else 'no longer deletion-protected'
            messages.success(request, f'Upload {upload_id} is {state}.')
            return redirect('view_uploaded_log', upload_id=upload_id)

        if action == 'delete':
            ok, message = trash_upload(request.user, uploaded_log)
            _flash(request, ok, message)
            return redirect('uploaded_logs') if ok else redirect('view_uploaded_log', upload_id=upload_id)

        if action == 'restore':
            _flash(request, *restore_upload(request.user, uploaded_log))
            return redirect('view_uploaded_log', upload_id=upload_id)

        if action == 'rename_forum_username':
            # The same rule and validation as every other rename: a trashed log stays as it is,
            # another helper's log only for staff, 1-100 characters.
            if uploaded_log.deleted_at is not None:
                messages.error(request, "A trashed log can't be renamed.")
            elif not user_can_rename_uploaded_log(request.user, uploaded_log):
                messages.error(request, "This log is assigned to another helper: only staff can rename it.")
            else:
                try:
                    rename_logs([uploaded_log], request.POST.get('forum_username', ''))
                except ValueError as exc:
                    messages.error(request, str(exc))
            return redirect('view_uploaded_log', upload_id=upload_id)

        if action == 'rename_machine_logs':
            _rename_machine_logs(request, uploaded_log)
            return redirect('view_uploaded_log', upload_id=upload_id)

        if action == 'assign_to_me':
            _flash(request, *assign_upload(request.user, uploaded_log))
            return redirect('view_uploaded_log', upload_id=upload_id)

        if action == 'unassign_to_general':
            _flash(request, *unassign_upload(request.user, uploaded_log))
            return redirect('view_uploaded_log', upload_id=upload_id)

    # Detection rules are editable, so a stored type can be stale; refresh it on view.
    type_changed = uploaded_log.recalculate_log_type()
    if type_changed:
        schedule_analysis_stats_recalc(uploaded_log)

    # Empty unless the log type has a converter and it found something to report.
    converted_response = convert_log_to_response(uploaded_log.log_type, uploaded_log.content)

    # None for log types without a highlighter (FRST etc.), which keep the plain view.
    highlight = highlight_log(uploaded_log.log_type, uploaded_log.content)
    correlation_context = {}
    analysis = None
    if highlight is not None and is_analyzed_log_type(uploaded_log.log_type):
        analysis = _apply_rule_statuses(uploaded_log, highlight, request.user)
    if highlight is not None and uploaded_log.log_type in UploadedLog.ANALYZED_LOG_TYPES:
        # What related logs say about the files of these lines (cached).
        correlation_context = page_correlation_context(uploaded_log, request.user, highlight)
    elif highlight is not None and request.user.is_authenticated:
        # Any other log: the FRST / Addition lines that point at its lines;
        # a Spor log's lines also link to each other.
        correlation_context = add_self_link_context(
            uploaded_log, page_reverse_correlation_context(uploaded_log, request.user),
        )
    if uploaded_log.log_type == 'Fixlog':
        # Same numbers as the Fixlog chips in the uploads / cases lists.
        fixlog_stats = [
            Stat('ops', str(uploaded_log.fixlog_total), ''),
            Stat('ok', str(uploaded_log.fixlog_success), 'c'),
            Stat('n/f', str(uploaded_log.fixlog_not_found), 'u'),
            Stat('err', str(uploaded_log.fixlog_error), 'b'),
        ]
        if highlight is None:
            # Too big to highlight: still show the stats above the plain view.
            highlight = HighlightResult(sections=[], summary=[], summary_title='Fixlog', stats=fixlog_stats)
        else:
            highlight.stats = fixlog_stats + highlight.stats
    elif uploaded_log.log_type == LOG_TYPE_SPOR and highlight is not None and counts_visible_to(uploaded_log, request.user):
        # Same numbers as the status chips in the uploads / cases lists.
        highlight.stats = uploaded_log.status_count_stats(off_statuses(request.user)) + highlight.stats

    # Stored centralbox verdicts for the log's SHA256s (database only; the page
    # asks for missing ones afterwards, so it never waits on centralbox).
    centralbox_context = {}
    if highlight is not None and uploaded_log.log_type in HASH_LOG_TYPES:
        centralbox_context = page_hash_context(uploaded_log, request.user)
        if uploaded_log.log_type in ('Fixlog', 'MAU', LOG_TYPE_SPOR):
            add_hash_summary(highlight, uploaded_log, centralbox_context)
        if request.user.is_authenticated:
            # A Spor line without a hash: the badge of its file's FILES hash (as its self links).
            add_self_hash_badges(uploaded_log, centralbox_context)
    if request.user.is_authenticated:
        # Resumes queued automatic fresh lookups after a restart (cheap when idle).
        centralbox_auto.ensure_auto_drainer()

    # The "related logs" tab: only how many there are now (one query); the
    # list itself loads when the tab is opened (related_logs_fragment). The
    # tab is always offered: its same-machine search covers other forum users.
    try:
        related_count = len(related_upload_ids(uploaded_log, request.user)[0])
    except Exception:
        logger.exception('Counting the related logs failed for %s', upload_id)
        related_count = 0

    # The tags found in the log, as its uploads list row shows them (viewer's rule set).
    try:
        found = found_tags_by_upload([uploaded_log.pk], resolve_viewer_rule_set_key(request.user))
        rule_tags = tags_for_listing(found.get(uploaded_log.pk, []))
    except Exception:
        logger.exception('Finding the tags failed for %s', upload_id)
        rule_tags = []

    response = render(request, 'view_uploaded_log.html', {
        'uploaded_log': uploaded_log,
        'converted_response': converted_response,
        'account_reply': _account_reply(request, uploaded_log, analysis),
        'highlight': highlight,
        'highlighted_html': render_highlighted_html(highlight),
        'centralbox': centralbox_context,
        'correlations': correlation_context,
        # The rule reasons of the lines' verdicts: their hover tooltips.
        'line_reasons': line_reasons(highlight) if highlight is not None else {},
        'related_count': related_count,
        'rule_tags': rule_tags,
        # The summary tab: the highlighter's summary or stats, or the tags found.
        'has_summary': bool(highlight is not None and highlight.has_summary) or bool(rule_tags),
        'has_info_tabs': True,
        # Training mode: an unassigned log would leave the helper's view.
        'can_unassign': not is_rule_restricted(request.user),
    })

    # After the page is built, so it never reads a half-written analysis. A
    # changed log type already started one above.
    page_key = _page_rule_set_key(uploaded_log, request.user)
    rescanning = not type_changed and schedule_view_rescan(uploaded_log, page_key)
    # The rescan makes a missing analysis too. Where none was started (a trashed
    # log, say) the page's analysis is made alone.
    if not rescanning and analysis is None and highlight is not None and is_analyzed_log_type(uploaded_log.log_type):
        schedule_cached_analysis_refresh(uploaded_log, page_key)
    return response


RELATED_LOGS_LIMIT = 100


def _correlated_line_counts(uploaded_log, user, logs):
    """{upload pk: (lines, title)}: how many lines the log and each related
    log share a correlation for. An FRST / Addition log counts its own lines
    with an entry from the other log (computed if needed: this runs after the
    page). Any other log counts the stored correlations of related FRST /
    Addition logs that have an entry from it (never computed here)."""
    by_upload_id = {log.upload_id: log.pk for log in logs}
    counts = {}
    if uploaded_log.log_type in UploadedLog.ANALYZED_LOG_TYPES:
        result = correlations_for_upload(uploaded_log, user)
        for entries in (result.get('lines') or {}).values():
            for upload_id in {entry.get('upload_id') for entry in entries if isinstance(entry, dict)}:
                if upload_id in by_upload_id:
                    counts[by_upload_id[upload_id]] = counts.get(by_upload_id[upload_id], 0) + 1
        title = 'lines of this log with a correlation from that log'
        return {pk: (n, title) for pk, n in counts.items()}
    analyzed = [log.pk for log in logs if log.log_type in UploadedLog.ANALYZED_LOG_TYPES]
    if not analyzed:
        return {}
    # Each log's current scope, as related_upload_ids picks it: the viewer's
    # case scope while the log is in one of their live cases, else the
    # forum-user scope (an old case row would be outdated).
    in_own_case = set(
        InfectionCaseLog.objects.filter(
            uploaded_log_id__in=analyzed, case__owner_id=user.pk, case__deleted_at__isnull=True,
        ).values_list('uploaded_log_id', flat=True)
    )
    case_key, user_key = correlation_scope_key(SCOPE_CASE, user), correlation_scope_key(SCOPE_USER, user)
    rows = {}
    for upload_pk, scope_key, payload in (
        CorrelationCache.objects.filter(upload_id__in=analyzed, scope_key__in=[case_key, user_key])
        .values_list('upload_id', 'scope_key', 'payload')
    ):
        if (scope_key == user_key) != (upload_pk in in_own_case):
            rows[upload_pk] = payload
    title = "lines of that log with a correlation from this log"
    result = {}
    for upload_pk, payload in rows.items():
        lines = (payload or {}).get('lines') if isinstance(payload, dict) else None
        if not isinstance(lines, dict):
            continue
        n = sum(
            1 for entries in lines.values()
            if isinstance(entries, list) and any(
                isinstance(entry, dict) and entry.get('upload_id') == uploaded_log.upload_id for entry in entries
            )
        )
        if n:
            result[upload_pk] = (n, title)
    return result


# The rename button of the related-logs tab checks at most this many
# same-machine logs (the tab lists 20).
RENAME_MACHINE_LOGS_LIMIT = 100


def _machine_rename_split(user, uploaded_log, machine_logs):
    """(logs the user may rename to the log's forum name, how many others
    differ but are assigned to another helper)."""
    differing = [log for log in machine_logs if name_key(log.forum_username) != name_key(uploaded_log.forum_username)]
    allowed = [log for log in differing if user_can_rename_uploaded_log(user, log)]
    return allowed, len(differing) - len(allowed)


def _rename_machine_logs(request, uploaded_log):
    """The related-logs tab's "rename these logs": the posted logs that are
    still same-machine logs of this one (anything else posted is ignored)
    get its forum name. Non-staff helpers can't rename logs assigned to
    another helper."""
    if uploaded_log.deleted_at is not None:
        messages.error(request, "A trashed log can't rename other logs.")
        return
    posted = set(collect_selected_ids(request.POST, 'upload_ids'))
    matched_pks = [
        pk for pk, _labels in same_machine_logs(uploaded_log, limit=RENAME_MACHINE_LOGS_LIMIT, user=request.user)
    ]
    candidates = list(
        UploadedLog.objects.live().filter(pk__in=matched_pks, upload_id__in=posted)
        .select_related('created_by', 'recipient_user')
    )
    allowed, blocked = _machine_rename_split(request.user, uploaded_log, candidates)
    renamed = rename_logs(allowed, uploaded_log.forum_username)
    if renamed:
        messages.success(
            request, f'Renamed {renamed} log{"s" if renamed != 1 else ""} to u/{uploaded_log.forum_username}.',
        )
    if blocked:
        messages.warning(
            request, f'{blocked} log{"s are" if blocked != 1 else " is"} assigned to other helpers and '
            'can only be renamed by them.',
        )
    if not renamed and not blocked:
        messages.info(request, 'No logs to rename.')


@login_required
@require_http_methods(["GET"])
def related_logs_fragment(request, upload_id):
    """The "related logs" tab of a log page as an HTML fragment: the logs
    correlations use (case_correlations.related_upload_ids), newest first,
    with chips, tags, a same-system badge and the correlated line count."""
    uploaded_log = get_object_or_404(visible_uploads(request.user), upload_id=upload_id)
    ids, scope, name = related_upload_ids(uploaded_log, request.user)
    related = UploadedLog.objects.filter(pk__in=ids).defer('content').order_by('-created_at', '-pk')
    total = related.count()
    logs = list(related[:RELATED_LOGS_LIMIT])
    # Logs outside the scope that look like the same machine (machine SID,
    # Disk ID, computer name + hardware), e.g. under another forum name.
    machine_matches = same_machine_logs(uploaded_log, exclude_pks=ids, user=request.user)
    machine_logs = []
    if machine_matches:
        by_pk = UploadedLog.objects.filter(pk__in=[pk for pk, _labels in machine_matches]).defer('content').in_bulk()
        for pk, labels in machine_matches:
            if pk in by_pk:
                log = by_pk[pk]
                log.machine_match = ', '.join(labels)
                machine_logs.append(log)
    shown = logs + machine_logs
    other_system = 0
    if shown:
        tags_by_upload = found_tags_by_upload([log.pk for log in shown], resolve_viewer_rule_set_key(request.user))
        verdicts = system_verdicts(uploaded_log, [log.pk for log in shown])
        # Names for the reasons of "other computer / profile" (never SIDs or disks).
        named = [pk for pk, (verdict, kind) in verdicts.items()
                 if verdict == SYSTEM_DIFFERENT and kind in (KIND_COMPUTER, KIND_PROFILE)]
        raw = {}
        if named:
            heads = UploadedLog.objects.filter(pk__in=named).annotate(
                head=Substr('content', 1, SYSTEM_SIGNAL_CHARS),
            ).values_list('pk', 'head')
            raw = {pk: extract_signals(head or '') for pk, head in heads}
        correlated = {}
        if logs:
            try:
                correlated = _correlated_line_counts(uploaded_log, request.user, logs)
            except Exception:
                logger.exception('Counting correlated lines failed for %s', upload_id)
        for log in shown:
            log.rule_tags = tags_for_listing(tags_by_upload.get(log.pk, []))
            log.system, kind = verdicts.get(log.pk, (SYSTEM_UNKNOWN, ''))
            log.system_reason = system_reason(log.system, kind, raw.get(log.pk))
            log.correlated_lines, log.correlated_title = correlated.get(log.pk, (0, ''))
        other_system = sum(1 for log in logs if log.system == SYSTEM_DIFFERENT)
    rename_candidates, rename_blocked = ([], 0)
    if uploaded_log.deleted_at is None:
        rename_candidates, rename_blocked = _machine_rename_split(request.user, uploaded_log, machine_logs)
    return render(request, 'partials/related_logs.html', {
        'this_log': uploaded_log,
        'logs': logs,
        'machine_logs': machine_logs,
        'rename_candidates': rename_candidates,
        'rename_blocked': rename_blocked,
        'scope': scope,
        'name': name,
        'more_count': max(0, total - len(logs)),
        'found_count': total + len(machine_logs),
        'other_system': other_system,
    })


@login_required
@require_http_methods(["GET"])
def diff_uploaded_logs_view(request, id1, id2):
    """Show a side-by-side diff of two uploaded logs. All users can diff any
    logs they may see (rule_sets.visible_uploads)."""
    log1 = get_object_or_404(visible_uploads(request.user), upload_id=id1, deleted_at__isnull=True)
    log2 = get_object_or_404(visible_uploads(request.user), upload_id=id2, deleted_at__isnull=True)

    lines1 = log1.content.splitlines()
    lines2 = log2.content.splitlines()

    matcher = difflib.SequenceMatcher(None, lines1, lines2, autojunk=False)
    rows = []
    left_lineno = 0
    right_lineno = 0

    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        left_chunk = lines1[i1:i2]
        right_chunk = lines2[j1:j2]

        if tag == 'equal':
            for left, right in zip(left_chunk, right_chunk):
                left_lineno += 1
                right_lineno += 1
                rows.append({'tag': 'equal', 'left': left, 'right': right,
                             'left_lineno': left_lineno, 'right_lineno': right_lineno})
        elif tag == 'replace':
            for k in range(max(len(left_chunk), len(right_chunk))):
                has_left = k < len(left_chunk)
                has_right = k < len(right_chunk)
                if has_left:
                    left_lineno += 1
                if has_right:
                    right_lineno += 1
                rows.append({
                    'tag': 'replace',
                    'left': left_chunk[k] if has_left else None,
                    'right': right_chunk[k] if has_right else None,
                    'left_lineno': left_lineno if has_left else None,
                    'right_lineno': right_lineno if has_right else None,
                })
        elif tag == 'delete':
            for line in left_chunk:
                left_lineno += 1
                rows.append({'tag': 'delete', 'left': line, 'right': None,
                             'left_lineno': left_lineno, 'right_lineno': None})
        elif tag == 'insert':
            for line in right_chunk:
                right_lineno += 1
                rows.append({'tag': 'insert', 'left': None, 'right': line,
                             'left_lineno': None, 'right_lineno': right_lineno})

    equal_count = sum(1 for r in rows if r['tag'] == 'equal')
    changed_count = len(rows) - equal_count

    return render(request, 'diff_uploaded_logs.html', {
        'log1': log1,
        'log2': log2,
        'rows': rows,
        'equal_count': equal_count,
        'changed_count': changed_count,
    })


@login_required
@require_http_methods(["GET", "POST"])
def uploads_trash_view(request):
    """Trash bin for soft-deleted uploaded logs."""
    action_scope_uploads = get_action_scoped_uploads(request.user)

    if request.method == 'POST':
        action = request.POST.get('action', '')

        selected_ids = collect_selected_ids(request.POST, 'selected_upload_ids')

        if action == 'restore':
            upload_id = request.POST.get('upload_id', '').strip()
            # Any visible channel: restore_upload checks who may restore (moderators: spam too).
            uploaded_log = get_object_or_404(
                visible_uploads(request.user), upload_id=upload_id, deleted_at__isnull=False,
            )
            _flash(request, *restore_upload(request.user, uploaded_log))
            return redirect_preserving_filters(request, 'uploads_trash')

        if action == 'delete_permanent':
            upload_id = request.POST.get('upload_id', '').strip()
            uploaded_log = get_object_or_404(action_scope_uploads, upload_id=upload_id, deleted_at__isnull=False)
            if not user_can_delete_uploaded_log(request.user, uploaded_log):
                messages.error(request, f'Only the assigned helper can permanently delete {upload_id}.')
                return redirect_preserving_filters(request, 'uploads_trash')
            if uploaded_log.is_protected:
                messages.error(request, f'Upload {upload_id} is deletion-protected. Remove protection first.')
                return redirect_preserving_filters(request, 'uploads_trash')
            uploaded_log.delete()
            messages.success(request, f'Upload {upload_id} permanently deleted.')
            return redirect_preserving_filters(request, 'uploads_trash')

        if action == 'restore_selected':
            return handle_restore_selected_action(request, selected_ids)

        if action == 'delete_permanent_selected':
            return handle_delete_permanent_selected_action(request, selected_ids)

        if action == 'empty_trash':
            trashed_logs = [log for log in action_scope_uploads.trashed()
                            if user_can_delete_uploaded_log(request.user, log)]
            count, protected_count = trash.empty_trash(trashed_logs)
            if not count:
                if protected_count:
                    messages.error(
                        request,
                        f'Nothing emptied: all {protected_count} upload(s) in your trash are deletion-protected.',
                    )
                else:
                    messages.error(request, 'You have no deleted uploads to clean from trash.')
                return redirect('uploads_trash')
            kept = f' {protected_count} protected upload(s) kept.' if protected_count else ''
            messages.success(request, f'Trash emptied ({count} upload(s) permanently deleted).{kept}')
            return redirect('uploads_trash')

        messages.error(request, 'Invalid action.')
        return redirect('uploads_trash')

    listing_context = _build_uploads_listing_context(request, deleted=True)
    return render(request, 'uploaded_logs.html', {
        **listing_context,
        'is_trash': True,
        'submit_url_name': 'uploads_trash',
        'selection_storage_key': 'fenrishub_selected_trash_ids',
    })


@deny_guests
@login_required
@require_http_methods(["GET"])
def download_uploaded_log(request, upload_id):
    """Download the raw content of an uploaded log as a text attachment."""
    uploaded_log = get_object_or_404(visible_uploads(request.user), upload_id=upload_id)

    safe_name = safe_log_filename(uploaded_log)

    response = HttpResponse(uploaded_log.content, content_type='text/plain; charset=utf-8')
    response['Content-Disposition'] = f'attachment; filename="{safe_name}"'
    return response


@deny_guests
@login_required
@require_http_methods(["GET"])
def uploaded_log_content_api(request, upload_id):
    """Return upload content for analyzer prefill. All users can fetch any
    log they may see (rule_sets.visible_uploads)."""
    uploaded_log = get_object_or_404(
        visible_uploads(request.user),
        upload_id=upload_id,
        deleted_at__isnull=True,
    )

    request.session['analyzer_last_upload_id'] = uploaded_log.upload_id
    request.session['analyzer_last_forum_username'] = uploaded_log.forum_username

    return JsonResponse(
        {
            'upload_id': uploaded_log.upload_id,
            'content': uploaded_log.content,
            'original_filename': uploaded_log.original_filename,
            'forum_username': uploaded_log.forum_username,
            'log_type': uploaded_log.log_type,
        }
    )
