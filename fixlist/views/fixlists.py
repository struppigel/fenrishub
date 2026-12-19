"""
Fixlist management views.

Handles: creating, editing, sharing, downloading, and managing fixlists.
"""

import re
from urllib.parse import urlencode

from django.shortcuts import render, redirect, get_object_or_404
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.views.decorators.http import require_http_methods
from django.views.decorators.csrf import csrf_exempt
from django.http import JsonResponse, HttpResponse, Http404
from django.core.paginator import Paginator
from django.db.models import F, Q
from django.urls import reverse
from django.utils import timezone

from .. import trash
from ..fix_message import effective_fix_message
from ..forum_names import distinct_names_of, name_q, spelled_as
from ..models import Fixlist, AccessLog
from ..rule_sets import can_see_upload, visible_uploads
from .guest import deny_guests
from .utils import _purge_old_trash, collect_selected_ids, get_valid_client_ip, non_empty_params, redirect_preserving_filters, check_missing_ids


def _log_access(request, fixlist):
    """An AccessLog row for a share / download of `fixlist`. The client IP is
    validated: a junk X-Forwarded-For ("unknown") is stored as none, not a 500."""
    AccessLog.objects.create(
        fixlist=fixlist,
        ip_address=get_valid_client_ip(request),
        user_agent=request.META.get('HTTP_USER_AGENT', ''),
    )


def _build_fixlists_listing_context(request, *, deleted: bool) -> dict:
    """Build shared listing context (search/filter/pagination) for fixlists pages.

    Used by both the dashboard and the fixlists trash. Reads `q`, `u`, and
    `page` from request.GET; flips between active and trashed fixlists via
    the `deleted` keyword. Always scoped to request.user as owner.
    """
    username_filter = request.GET.get('u', '').strip()
    search_query = request.GET.get('q', '').strip()

    base_qs = Fixlist.objects.filter(owner=request.user, deleted_at__isnull=not deleted)
    fixlists_qs = base_qs
    if username_filter:
        fixlists_qs = fixlists_qs.filter(name_q('username', username_filter))
    if search_query:
        fixlists_qs = fixlists_qs.filter(
            Q(username__icontains=search_query) | Q(share_token__icontains=search_query)
        )
    if deleted:
        fixlists_qs = fixlists_qs.order_by('-deleted_at')

    page_obj = Paginator(fixlists_qs, 10).get_page(request.GET.get('page'))

    # One entry per forum user, whatever case its fixlists spell it in.
    all_usernames = distinct_names_of(base_qs, 'username')
    if username_filter:
        username_filter = spelled_as(username_filter, all_usernames)

    pagination_params = non_empty_params(
        u=username_filter,
        q=search_query,
    )

    return {
        'fixlists': page_obj.object_list,
        'page_obj': page_obj,
        'username_filter': username_filter,
        'all_usernames': all_usernames,
        'search_query': search_query,
        'pagination_query': urlencode(pagination_params),
    }


def _check_protected_fixlists(request, qs, *, verb, target):
    """Return error redirect if any fixlist in `qs` is deletion-protected; else None."""
    protected = qs.filter(is_protected=True).values_list('username', flat=True)
    if trash.protected_names_error(request, protected, verb=verb):
        return redirect_preserving_filters(request, target)
    return None


def handle_fixlist_delete_selected_action(request, selected_pks: list) -> HttpResponse:
    """Move multiple selected fixlists to trash."""
    if not selected_pks:
        messages.error(request, 'Select at least one fixlist to delete.')
        return redirect_preserving_filters(request, 'dashboard')

    qs = Fixlist.objects.filter(pk__in=selected_pks, owner=request.user, deleted_at__isnull=True)
    found_pks = {str(pk) for pk in qs.values_list('pk', flat=True)}
    if resp := check_missing_ids(request, selected_pks, found_pks,
                                 item_label='fixlist', target='dashboard'):
        return resp
    if resp := _check_protected_fixlists(request, qs, verb='delete', target='dashboard'):
        return resp

    count = qs.move_to_trash()
    _purge_old_trash()
    messages.success(request, f'Moved {count} fixlist(s) to trash.')
    return redirect_preserving_filters(request, 'dashboard')


def handle_fixlist_restore_selected_action(request, selected_pks: list) -> HttpResponse:
    """Restore multiple selected trashed fixlists."""
    if not selected_pks:
        messages.error(request, 'Select at least one fixlist to restore.')
        return redirect_preserving_filters(request, 'fixlists_trash')

    qs = Fixlist.objects.filter(pk__in=selected_pks, owner=request.user, deleted_at__isnull=False)
    found_pks = {str(pk) for pk in qs.values_list('pk', flat=True)}
    if resp := check_missing_ids(request, selected_pks, found_pks,
                                 item_label='fixlist', target='fixlists_trash', in_trash=True):
        return resp

    count = qs.update(deleted_at=None)
    messages.success(request, f'Restored {count} fixlist(s).')
    return redirect_preserving_filters(request, 'fixlists_trash')


def handle_fixlist_delete_permanent_selected_action(request, selected_pks: list) -> HttpResponse:
    """Permanently delete multiple selected trashed fixlists."""
    if not selected_pks:
        messages.error(request, 'Select at least one fixlist to delete.')
        return redirect_preserving_filters(request, 'fixlists_trash')

    qs = Fixlist.objects.filter(pk__in=selected_pks, owner=request.user, deleted_at__isnull=False)
    found_pks = {str(pk) for pk in qs.values_list('pk', flat=True)}
    if resp := check_missing_ids(request, selected_pks, found_pks,
                                 item_label='fixlist', target='fixlists_trash', in_trash=True):
        return resp
    if resp := _check_protected_fixlists(request, qs, verb='permanently delete',
                                         target='fixlists_trash'):
        return resp

    count = qs.count()
    qs.delete()
    messages.success(request, f'Permanently deleted {count} fixlist(s).')
    return redirect_preserving_filters(request, 'fixlists_trash')


def _is_fixlist_owner(user, fixlist):
    return user.is_authenticated and user == fixlist.owner


def _extract_frst_run_path(log_text: str) -> str:
    if not log_text:
        return ''

    match = re.search(r'^\s*Running from\s+(.+?)\s*$', log_text, flags=re.IGNORECASE | re.MULTILINE)
    if not match:
        return ''

    raw_path = match.group(1).strip()
    if re.search(r'\\frst(?:64)?\.exe$', raw_path, flags=re.IGNORECASE):
        return re.sub(r'\\[^\\]+$', '', raw_path)

    return raw_path


def _share_url(request, fixlist):
    return request.build_absolute_uri(f'/share/{fixlist.share_token}/')


def _resolve_save_time_placeholders(request, fixlist):
    """Fill the speech placeholders that only have a value once the fixlist exists.

    The analyzer resolves speech placeholders the moment a speech is inserted,
    but the response is written before the fixlist is saved: there is no share
    link yet, and the FRST path belongs to the source log. Those tokens are left
    in the text at insert time and filled here instead. {USERNAME} and
    {HELPERNAME} are filled too, for a speech inserted with no log loaded - the
    fixlist knows both by now.

    As in the analyzer, a token with no value stays in the text, so a reply that
    still needs attention is visibly unfinished.
    """
    text = fixlist.response or ''
    if '{' not in text:
        return

    replacements = {'{FIXLISTLINK}': _share_url(request, fixlist)}
    if '{FRSTPATH}' in text and fixlist.source_uploaded_log_id:
        source = fixlist.source_uploaded_log
        if source is not None and not can_see_upload(request.user, source):
            source = None
        frst_path = _extract_frst_run_path((source.content if source else '') or '')
        if frst_path:
            replacements['{FRSTPATH}'] = frst_path
    if fixlist.username and fixlist.username != 'Unknown':
        replacements['{USERNAME}'] = fixlist.username
    if fixlist.owner_id:
        replacements['{HELPERNAME}'] = fixlist.owner.username

    for token, value in replacements.items():
        text = text.replace(token, value)
    fixlist.response = text


def _assert_can_access_shared_fixlist(request, fixlist):
    if fixlist.deleted_at is not None and not _is_fixlist_owner(request.user, fixlist):
        raise Http404
    if not fixlist.is_public and not request.user.is_authenticated:
        raise Http404


# Public share links get posted on forums and end up in search results. The
# header (not robots.txt) is what keeps them out: a Disallow would stop crawlers
# from fetching the page and ever seeing the noindex, and it is the only signal
# that covers the text/plain download.
NOINDEX_DIRECTIVES = 'noindex, nofollow, noarchive, nosnippet'


def _noindex(response):
    response['X-Robots-Tag'] = NOINDEX_DIRECTIVES
    return response


@login_required
@require_http_methods(["GET", "POST"])
def dashboard_view(request):
    """List all fixlists for the logged-in user with search/filter/bulk actions."""
    if request.method == 'POST':
        action = request.POST.get('action', '')
        selected_pks = collect_selected_ids(request.POST, 'selected_pks')

        if action == 'delete_selected':
            return handle_fixlist_delete_selected_action(request, selected_pks)

        messages.error(request, 'Invalid action.')
        return redirect('dashboard')

    listing_context = _build_fixlists_listing_context(request, deleted=False)
    fixlist_trash_count = Fixlist.objects.filter(
        owner=request.user, deleted_at__isnull=False
    ).count()
    return render(request, 'dashboard.html', {
        **listing_context,
        'fixlist_trash_count': fixlist_trash_count,
        'is_trash': False,
        'submit_url_name': 'dashboard',
        'selection_storage_key': 'fenrishub_selected_fixlist_pks',
    })


@deny_guests
@login_required
@require_http_methods(["GET", "POST"])
def create_fixlist_view(request):
    """Create a new fixlist on a dedicated page."""
    if request.method == 'POST':
        username = (request.POST.get('username', '') or '').strip()
        content = request.POST.get('content', '')
        internal_note = request.POST.get('internal_note', '')
        # An absent key means the caller does not manage the response, so the stored
        # one is preserved. An empty string is a deliberate clear.
        response_text = request.POST.get('response')
        source_upload_id = (request.POST.get('source_upload_id', '') or '').strip()
        fixlist_id = (request.POST.get('fixlist_id', '') or '').strip()
        source_uploaded_log = None

        # Editing an existing fixlist from the analyzer: update in place instead of
        # creating a duplicate. Only the content and (when posted) the response are
        # replaced; username / internal_note / source_uploaded_log / visibility are
        # preserved. An unknown, non-owned or trashed id is ignored and falls through
        # to the create path below.
        if fixlist_id.isdigit():
            existing = Fixlist.objects.filter(
                pk=int(fixlist_id),
                owner=request.user,
                deleted_at__isnull=True,
            ).first()
            if existing is not None:
                existing.content = content
                update_fields = ['content', 'line_count', 'updated_at']
                if response_text is not None:
                    update_fields.extend(existing.set_response(response_text))
                    _resolve_save_time_placeholders(request, existing)
                existing.save(update_fields=update_fields)
                return redirect('view_fixlist', pk=existing.pk)

        if source_upload_id:
            source_uploaded_log = visible_uploads(request.user).filter(
                upload_id=source_upload_id,
                deleted_at__isnull=True,
            ).only('id', 'forum_username').first()

        if not username and source_uploaded_log and source_uploaded_log.forum_username:
            username = source_uploaded_log.forum_username
        if not username:
            username = 'Unknown'

        fixlist = Fixlist(
            owner=request.user,
            source_uploaded_log=source_uploaded_log,
            username=username,
            content=content,
            internal_note=internal_note,
            is_public=True,
        )
        # Minted up front rather than left to save(), so {FIXLISTLINK} can be
        # filled before the one and only insert.
        fixlist.share_token = Fixlist.generate_share_token()
        fixlist.set_response(response_text)
        _resolve_save_time_placeholders(request, fixlist)
        fixlist.save()

        return redirect('view_fixlist', pk=fixlist.pk)

    prefill_username = (request.session.pop('analyzer_last_forum_username', '') or '').strip()
    prefill_upload_id = (request.session.pop('analyzer_last_upload_id', '') or '').strip()

    if not prefill_username and prefill_upload_id:
        prefill_upload = visible_uploads(request.user).filter(
            upload_id=prefill_upload_id,
            deleted_at__isnull=True,
        ).only('forum_username').first()
        if prefill_upload and prefill_upload.forum_username:
            prefill_username = prefill_upload.forum_username

    return render(request, 'create_fixlist.html', {
        'prefill_username': prefill_username,
        'prefill_upload_id': prefill_upload_id,
    })


@login_required
@require_http_methods(["GET", "POST"])
def fixlists_trash_view(request):
    """Trash bin for soft-deleted fixlists."""
    if request.method == 'POST':
        action = request.POST.get('action', '')
        selected_pks = collect_selected_ids(request.POST, 'selected_pks')

        if action == 'restore':
            pk = request.POST.get('pk', '').strip()
            fixlist = get_object_or_404(Fixlist, pk=pk, owner=request.user, deleted_at__isnull=False)
            trash.restore(fixlist)
            messages.success(request, f'Fixlist "{fixlist.username}" restored.')
            return redirect('fixlists_trash')

        if action == 'delete_permanent':
            pk = request.POST.get('pk', '').strip()
            fixlist = get_object_or_404(Fixlist, pk=pk, owner=request.user, deleted_at__isnull=False)
            if fixlist.is_protected:
                messages.error(
                    request,
                    f'Fixlist "{fixlist.username}" is deletion-protected. Remove protection first.',
                )
                return redirect('fixlists_trash')
            username = fixlist.username
            fixlist.delete()
            messages.success(request, f'Fixlist "{username}" permanently deleted.')
            return redirect('fixlists_trash')

        if action == 'restore_selected':
            return handle_fixlist_restore_selected_action(request, selected_pks)

        if action == 'delete_permanent_selected':
            return handle_fixlist_delete_permanent_selected_action(request, selected_pks)

        if action == 'empty_trash':
            count, protected_count = trash.empty_trash(Fixlist.objects.trashed().filter(owner=request.user))
            kept = f' {protected_count} protected fixlist(s) kept.' if protected_count else ''
            messages.success(request, f'Trash emptied ({count} fixlist(s) permanently deleted).{kept}')
            return redirect('fixlists_trash')

        messages.error(request, 'Invalid action.')
        return redirect('fixlists_trash')

    listing_context = _build_fixlists_listing_context(request, deleted=True)
    return render(request, 'dashboard.html', {
        **listing_context,
        'is_trash': True,
        'submit_url_name': 'fixlists_trash',
        'selection_storage_key': 'fenrishub_selected_fixlist_trash_pks',
    })


@login_required
@require_http_methods(["GET", "POST"])
def view_fixlist(request, pk):
    """View and edit a fixlist.

    Any logged-in helper can read another helper's fixlist (case timelines link
    here); only the owner can change it. A trashed fixlist stays the owner's.
    """
    fixlist = get_object_or_404(
        Fixlist.objects.select_related('source_uploaded_log', 'owner').filter(
            Q(owner=request.user) | Q(deleted_at__isnull=True)
        ),
        pk=pk,
    )
    can_edit = _is_fixlist_owner(request.user, fixlist)

    if request.method == 'POST':
        if not can_edit:
            messages.error(request, 'Only the owner of this fixlist can modify it.')
            return redirect('view_fixlist', pk=fixlist.pk)
        action = request.POST.get('action', '')
        
        if action == 'update':
            fixlist.username = request.POST.get('username', fixlist.username)
            fixlist.content = request.POST.get('content', fixlist.content)
            fixlist.internal_note = request.POST.get('internal_note', fixlist.internal_note)
            fixlist.set_response(request.POST.get('response', fixlist.response))
            _resolve_save_time_placeholders(request, fixlist)
            fixlist.save()
            saved_at = timezone.localtime(fixlist.updated_at).strftime('%H:%M:%S')
            messages.success(request, f'fixlist saved at {saved_at}')
            # Saving from the response tab must come back to the response tab.
            target = reverse('view_fixlist', args=[fixlist.pk])
            if request.POST.get('tab') == 'response':
                target = f'{target}?tab=response'
            return redirect(target)
        
        elif action == 'delete':
            if fixlist.is_protected:
                messages.error(
                    request,
                    f'Fixlist "{fixlist.username}" is deletion-protected. Remove protection first.',
                )
                if request.POST.get('next') == 'dashboard':
                    return redirect('dashboard')
                return redirect('view_fixlist', pk=fixlist.pk)
            trash.soft_delete(fixlist)
            _purge_old_trash()
            messages.success(request, f'Fixlist "{fixlist.username}" moved to trash.')
            return redirect('dashboard')

        elif action in ('protect', 'unprotect'):
            fixlist.is_protected = action == 'protect'
            fixlist.save(update_fields=['is_protected'])
            state = 'protected from deletion' if fixlist.is_protected else 'no longer deletion-protected'
            messages.success(request, f'Fixlist "{fixlist.username}" is {state}.')
            if request.POST.get('next') == 'dashboard':
                return redirect('dashboard')
            return redirect('view_fixlist', pk=fixlist.pk)

        elif action == 'disable_public':
            fixlist.is_public = False
            fixlist.save(update_fields=['is_public'])
            from_dashboard = request.POST.get('next') == 'dashboard'
            if from_dashboard:
                messages.success(request, f'Fixlist "{fixlist.username}" is now hidden from guests.')
            if from_dashboard:
                return redirect('dashboard')
            return redirect('view_fixlist', pk=fixlist.pk)

        elif action == 'enable_public':
            fixlist.is_public = True
            fixlist.save(update_fields=['is_public'])
            messages.success(request, f'Fixlist "{fixlist.username}" is now public.')
            if request.POST.get('next') == 'dashboard':
                return redirect('dashboard')
            return redirect('view_fixlist', pk=fixlist.pk)
    
    share_url = _share_url(request, fixlist)
    # The helper's FRST fix speech, also edited in the profile.
    frst_fix_message_template = effective_fix_message(request.user)
    # A source log the viewer may not see is neither linked nor read (rule_sets.visible_uploads).
    source_uploaded_log = fixlist.source_uploaded_log
    if source_uploaded_log is not None and not can_see_upload(request.user, source_uploaded_log):
        source_uploaded_log = None
    frst_run_path = _extract_frst_run_path((source_uploaded_log.content if source_uploaded_log else '') or '')

    context = {
        'fixlist': fixlist,
        'can_edit': can_edit,
        'share_url': share_url,
        'guest_preview_url': f'{share_url}?preview=guest',
        'frst_fix_message_template': frst_fix_message_template,
        'source_uploaded_log': source_uploaded_log,
        'frst_run_path': frst_run_path,
        # Rendering the open tab server-side avoids a flash and makes the
        # ?tab=response deep link from the case timeline deterministic.
        'active_tab': 'response' if request.GET.get('tab') == 'response' else 'content',
    }
    return render(request, 'view_fixlist.html', context)


@require_http_methods(["GET"])
def shared_fixlist_view(request, token):
    """View a shared fixlist (non-authenticated access)."""
    fixlist = get_object_or_404(Fixlist, share_token=token)
    _assert_can_access_shared_fixlist(request, fixlist)

    # Log access
    _log_access(request, fixlist)

    # Let the owner preview the page as a guest with ?preview=guest.
    preview_as_guest = (
        request.GET.get('preview') == 'guest'
        and request.user.is_authenticated
        and request.user == fixlist.owner
    )

    # Check if user should be treated as owner for UI behavior.
    is_owner = _is_fixlist_owner(request.user, fixlist) and not preview_as_guest
    
    context = {
        'fixlist': fixlist,
        'is_owner': is_owner,
        'preview_as_guest': preview_as_guest,
        'hide_authenticated_chrome': preview_as_guest,
        'robots_directives': NOINDEX_DIRECTIVES,
    }
    return _noindex(render(request, 'shared_fixlist.html', context))


@require_http_methods(["GET"])
def download_fixlist(request, token):
    """Download a fixlist as a text file."""
    fixlist = get_object_or_404(Fixlist, share_token=token)
    _assert_can_access_shared_fixlist(request, fixlist)
    Fixlist.objects.filter(pk=fixlist.pk).update(download_count=F('download_count') + 1)
    
    # Log access
    _log_access(request, fixlist)
    
    response = HttpResponse(fixlist.content, content_type='text/plain')
    response['Content-Disposition'] = 'attachment; filename="Fixlist.txt"'
    return _noindex(response)


@require_http_methods(["POST"])
@csrf_exempt
def copy_to_clipboard_api(request, token):
    """API endpoint for copying fixlist content."""
    fixlist = get_object_or_404(Fixlist, share_token=token)
    _assert_can_access_shared_fixlist(request, fixlist)

    _log_access(request, fixlist)
    
    return _noindex(JsonResponse({'content': fixlist.content}))
