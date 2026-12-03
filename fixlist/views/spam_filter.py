"""Moderator-managed spam filter rules: list, add, edit, test, apply to existing logs, statistics."""

from urllib.parse import urlencode

from django.contrib import messages
from django.core.exceptions import ValidationError
from django.core.paginator import Paginator
from django.db.models import Count, Max, Q
from django.http import JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_http_methods

from .. import spam_filter
from ..models import LOG_TYPE_UNKNOWN, SpamFilterHit, SpamFilterRule, detect_log_type
from ..tagging import pattern_error
from ..validators import PayloadValidator
from .guest import moderator_required
from .utils import flash_validation_errors

TEST_CONTENT_MAX_CHARS = 2_000_000
PATTERN_ATTRS = [attr for attr, _field, _label in SpamFilterRule.PATTERN_FIELDS]


def _form_state_from_rule(rule: SpamFilterRule | None) -> dict:
    if rule is None:
        return {
            'pk': '', 'name': '', 'notes': '',
            **{attr: '' for attr in PATTERN_ATTRS},
            # Spam is mostly text no log type rule recognizes.
            'log_types': [LOG_TYPE_UNKNOWN],
            'min_content_length': '', 'max_content_length': '',
            'ignore_case': True, 'is_enabled': True,
        }
    return {
        'pk': str(rule.pk),
        'name': rule.name,
        'notes': rule.notes,
        **{attr: getattr(rule, attr) for attr in PATTERN_ATTRS},
        'log_types': list(rule.log_types or []),
        'min_content_length': '' if rule.min_content_length is None else str(rule.min_content_length),
        'max_content_length': '' if rule.max_content_length is None else str(rule.max_content_length),
        'ignore_case': rule.ignore_case,
        'is_enabled': rule.is_enabled,
    }


def _form_state_from_post(request) -> dict:
    return {
        'pk': request.POST.get('pk', '').strip(),
        'name': request.POST.get('name', '').strip(),
        'notes': request.POST.get('notes', ''),
        **{attr: request.POST.get(attr, '').strip() for attr in PATTERN_ATTRS},
        'log_types': request.POST.getlist('log_types'),
        'min_content_length': request.POST.get('min_content_length', '').strip(),
        'max_content_length': request.POST.get('max_content_length', '').strip(),
        'ignore_case': request.POST.get('ignore_case') == 'on',
        'is_enabled': request.POST.get('is_enabled') == 'on',
    }


def _parse_length(raw, label, errors):
    """A length bound from form text: None when empty; adds to `errors` when invalid."""
    if raw is None or str(raw).strip() == '':
        return None
    try:
        value = int(str(raw).strip())
    except ValueError:
        errors.append(f'{label} must be a whole number.')
        return None
    if value < 0:
        errors.append(f'{label} must not be negative.')
        return None
    return value


def _apply_form_to_rule(rule: SpamFilterRule, form: dict) -> list:
    errors = []
    if not form['name']:
        errors.append('Name is required.')
    elif len(form['name']) > 120:
        errors.append('Name must be at most 120 characters.')
    min_length = _parse_length(form['min_content_length'], 'Minimum length', errors)
    max_length = _parse_length(form['max_content_length'], 'Maximum length', errors)
    if errors:
        return errors
    rule.name = form['name']
    rule.notes = form['notes']
    for attr in PATTERN_ATTRS:
        setattr(rule, attr, form[attr])
    rule.log_types = form['log_types']
    rule.min_content_length = min_length
    rule.max_content_length = max_length
    rule.ignore_case = form['ignore_case']
    rule.is_enabled = form['is_enabled']
    return []


def _save_from_post(request, rule: SpamFilterRule, verb: str):
    """Validate and save the posted form into `rule`; (form, saved)."""
    form = _form_state_from_post(request)
    # A saved log type that is no longer known has no checkbox, so it is not
    # posted back; saving without any would widen the rule to every type.
    choices = SpamFilterRule.log_type_choices()
    stale = [name for name in (rule.log_types or []) if name not in choices]
    if stale and not form['log_types']:
        messages.error(
            request,
            f'The saved log type {", ".join(stale)} no longer exists. Check the log types this rule should match.',
        )
        form['log_types'] = stale
        return form, False
    errors = _apply_form_to_rule(rule, form)
    if errors:
        for err in errors:
            messages.error(request, err)
        return form, False
    try:
        rule.full_clean()
    except ValidationError as exc:
        flash_validation_errors(request, exc)
        return form, False
    rule.save()
    messages.success(request, f'Spam rule "{rule.name}" {verb}.')
    return form, True


def _render_form(request, form, editing):
    choices = SpamFilterRule.log_type_choices()
    return render(request, 'add_spam_rule.html', {
        'form': form,
        'editing': editing,
        'log_type_choices': choices,
        # Saved types that are no longer known: warned about, not offered.
        'stale_log_types': [name for name in form['log_types'] if name not in choices],
        'preview_max_logs': spam_filter.DRAFT_PREVIEW_MAX_LOGS,
        'pattern_fields': [
            {'attr': attr, 'label': label, 'value': form[attr]}
            for attr, _field, label in SpamFilterRule.PATTERN_FIELDS
        ],
    })


def _with_hit_counts(qs):
    return qs.annotate(
        hit_total=Count('hits'),
        restored_total=Count('hits', filter=Q(hits__restored_at__isnull=False)),
        last_hit_at=Max('hits__created_at'),
    )


@moderator_required
@require_http_methods(['GET'])
def spam_rules_view(request):
    search_q = (request.GET.get('q') or '').strip()
    qs = SpamFilterRule.objects.order_by('-updated_at', '-id')
    if search_q:
        match = Q(name__icontains=search_q) | Q(notes__icontains=search_q)
        for attr in PATTERN_ATTRS:
            match |= Q(**{f'{attr}__icontains': search_q})
        qs = qs.filter(match)
    page_obj = Paginator(_with_hit_counts(qs), 20).get_page(request.GET.get('page'))
    for rule in page_obj:
        rule.conditions = [(label, pattern) for _field, pattern, label in rule.patterns()]
        if rule.log_types:
            rule.conditions.append(('log type', ', '.join(rule.log_types)))
    return render(request, 'spam_rules.html', {
        'rules': page_obj.object_list,
        'page_obj': page_obj,
        'search_q': search_q,
        'pagination_query': urlencode({'q': search_q}) if search_q else '',
    })


@moderator_required
@require_http_methods(['GET', 'POST'])
def add_spam_rule_view(request):
    if request.method == 'POST':
        form, saved = _save_from_post(request, SpamFilterRule(created_by=request.user), 'created')
        if saved:
            return redirect('spam_rules')
    else:
        form = _form_state_from_rule(None)
    return _render_form(request, form, editing=False)


@moderator_required
@require_http_methods(['GET', 'POST'])
def edit_spam_rule_view(request, pk: int):
    rule = get_object_or_404(SpamFilterRule, pk=pk)
    if request.method == 'POST':
        form, saved = _save_from_post(request, rule, 'updated')
        if saved:
            return redirect('spam_rules')
    else:
        form = _form_state_from_rule(rule)
    return _render_form(request, form, editing=True)


@moderator_required
@require_http_methods(['POST'])
def delete_spam_rule_view(request, pk: int):
    rule = get_object_or_404(SpamFilterRule, pk=pk)
    name = rule.name
    rule.delete()
    messages.success(request, f'Spam rule "{name}" deleted. Its statistics are kept.')
    return redirect('spam_rules')


@moderator_required
@require_http_methods(['POST'])
def toggle_spam_rule_view(request, pk: int):
    rule = get_object_or_404(SpamFilterRule, pk=pk)
    rule.is_enabled = not rule.is_enabled
    rule.save(update_fields=['is_enabled', 'updated_at'])
    messages.success(request, f'Spam rule "{rule.name}" {"enabled" if rule.is_enabled else "disabled"}.')
    return redirect('spam_rules')


def _draft_rule_from_payload(payload) -> tuple[SpamFilterRule, dict]:
    """An unsaved rule from the form's fields in a JSON body, and {field: message}
    of the fields that cannot be saved like this (those are left empty)."""
    errors = {}
    length_errors = []
    rule = SpamFilterRule(
        name='draft',
        ignore_case=bool(payload.get('ignore_case', True)),
        min_content_length=_parse_length(payload.get('min_content_length'), 'Minimum length', length_errors),
        max_content_length=_parse_length(payload.get('max_content_length'), 'Maximum length', length_errors),
    )
    if length_errors:
        errors['length'] = ' '.join(length_errors)
    log_types = payload.get('log_types') or []
    if isinstance(log_types, list):
        choices = SpamFilterRule.log_type_choices()
        rule.log_types = [name for name in log_types if name in choices]
    for attr, _field, label in SpamFilterRule.PATTERN_FIELDS:
        value = str(payload.get(attr) or '').strip()
        message = pattern_error(value, label=f'{label.capitalize()} regex', subject='upload') if value else None
        if message:
            errors[attr] = message
        else:
            setattr(rule, attr, value)
    if not errors and rule.log_types and not rule.patterns() and not rule.has_length_bounds():
        errors['rule'] = 'A log type alone is not enough; add a regex or a content length bound.'
    return rule, errors


@moderator_required
@require_http_methods(['POST'])
def test_spam_rule_api(request):
    """Test a rule's conditions on sample values without saving it.

    Body JSON: the rule's fields (content_pattern, username_pattern,
    filename_pattern, log_types, min_content_length, max_content_length,
    ignore_case) and the sample (content, forum_username, original_filename).
    Response: {matches, errors: {field: message}, detected_log_type,
    content_length, length_ok, fields: [{attr, label, matches}]}.
    """
    payload, error = PayloadValidator.json_object(request)
    if error:
        return error
    content = payload.get('content') or ''
    if not isinstance(content, str):
        return JsonResponse({'error': 'Content must be text.'}, status=400)
    if len(content) > TEST_CONTENT_MAX_CHARS:
        return JsonResponse({'error': f'Content too large (max {TEST_CONTENT_MAX_CHARS:,} chars).'}, status=400)

    rule, errors = _draft_rule_from_payload(payload)
    log_type = detect_log_type(content) if content else 'Unknown'
    sample = {
        'content': content,
        'forum_username': str(payload.get('forum_username') or ''),
        'original_filename': str(payload.get('original_filename') or ''),
        'log_type': log_type,
    }
    compiled = spam_filter.CompiledRule(rule)
    fields = []
    if not errors:
        for upload_field, regex in compiled.checks:
            label = next(label for _attr, field, label in SpamFilterRule.PATTERN_FIELDS if field == upload_field)
            fields.append({'label': label, 'matches': bool(regex and regex.search(sample[upload_field]))})
        if rule.log_types:
            fields.append({'label': 'log type', 'matches': compiled.log_type_ok(log_type)})
    length_ok = compiled.length_ok(len(content))
    return JsonResponse({
        'matches': not errors and rule.has_conditions() and length_ok and all(f['matches'] for f in fields),
        'errors': errors,
        'detected_log_type': log_type,
        'content_length': len(content),
        'has_length_bounds': rule.has_length_bounds(),
        'length_ok': length_ok,
        'fields': fields,
    })


@moderator_required
@require_http_methods(['POST'])
def test_spam_rule_logs_api(request):
    """Test an unsaved rule on the newest live logs (see spam_filter.preview_draft_rule).

    Body JSON: the rule's fields, as for test_spam_rule_api.
    Response: {logs_scanned, max_logs, timed_out, matches: [{upload_id,
    forum_username, original_filename, log_type, content_length, channel,
    created_at, trashed, protected, restored, from_helper}]}, or {errors} when the rule cannot be
    saved like this, or has no condition yet.
    """
    payload, error = PayloadValidator.json_object(request)
    if error:
        return error
    rule, errors = _draft_rule_from_payload(payload)
    if errors:
        return JsonResponse({'errors': errors})
    if not rule.has_conditions():
        return JsonResponse({'errors': {'rule': 'Set a regex, a log type or a length bound to preview.'}})
    result = spam_filter.preview_draft_rule(rule)
    return JsonResponse({
        'logs_scanned': result['logs_scanned'],
        'max_logs': spam_filter.DRAFT_PREVIEW_MAX_LOGS,
        'timed_out': result['timed_out'],
        'matches': [
            {
                'upload_id': row['upload_id'],
                'forum_username': row['forum_username'],
                'original_filename': row['original_filename'],
                'log_type': row['log_type'],
                'content_length': row['content_chars'] or 0,
                'channel': row['recipient_user__username'] or 'general',
                'created_at': timezone.localtime(row['created_at']).strftime('%Y-%m-%d %H:%M'),
                'trashed': row['deleted_at'] is not None,
                'spam': row['is_spam'],
                'protected': row['is_protected'],
                'restored': row['spam_exempt'],
                'from_helper': row['uploaded_logged_in'] is True or row['created_by_id'] is not None,
            }
            for row in result['matches']
        ],
    })


@moderator_required
@require_http_methods(['POST'])
def apply_spam_rules_view(request):
    """Trash every live log the enabled rules match, in the background."""
    if not SpamFilterRule.objects.filter(is_enabled=True).exists():
        messages.error(request, 'No spam rule is enabled, so there is nothing to apply.')
        return redirect('spam_rules')
    if spam_filter.apply_to_existing():
        messages.success(
            request,
            'Applying the enabled spam rules to existing logs in the background. '
            'Caught logs show up in the trash as spam and in the statistics.',
        )
    else:
        messages.error(request, 'The spam rules are being applied to existing logs already.')
    return redirect('spam_rules')


@moderator_required
@require_http_methods(['GET'])
def spam_stats_view(request):
    from .statistics import _bucket_axis, _granularity, _resolve_range
    from .statistics_spam import spam_stats

    start_date, end_date, start_dt, end_dt = _resolve_range(request)
    granularity = _granularity(start_date, end_date)
    axis = _bucket_axis(start_date, end_date, granularity)
    return render(request, 'spam_stats.html', {
        'start_date': start_date.isoformat(),
        'end_date': end_date.isoformat(),
        'granularity': granularity,
        'excerpt_chars': SpamFilterHit.EXCERPT_CHARS,
        'spam': spam_stats(start_dt, end_dt, axis, granularity, timezone.get_current_timezone()),
    })
