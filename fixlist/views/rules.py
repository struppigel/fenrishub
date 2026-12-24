"""
Classification rule management views.

Handles: creating, editing, deleting, testing, and viewing classification rules.
"""

import heapq
import json
import re
import time
from urllib.parse import urlencode
from django.shortcuts import render, redirect, get_object_or_404
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.contrib.auth.models import User
from django.views.decorators.http import require_http_methods
from django.http import JsonResponse
from django.urls import reverse
from django.core.paginator import Paginator
from django.db import transaction
from django.db.models import Q, Case, Exists, OuterRef, When
from django.db.models.functions import Lower

from .. import alert_text, frst_extractors, regex_engine, script_matcher, spor_extractors
from ..log_layout import normalize_block_text
from ..analyzer import (
    parse_rule_line, inspect_line_matches, VALID_STATUSES,
    evaluate_regex_pattern, REPARSE_FIELDS, _get_cached_rule_buckets, fact_rule_ids_matching_line,
)
from ..log_types import (
    ALL_LOG_TYPES, DEFAULT_RULE_LOG_TYPES, LOG_TYPE_SPOR, default_rule_scope, normalize_log_type_selection,
    rule_scope_log_type, scope_payload,
)
from ..models import (
    ClassificationRule,
    Fact,
    FactRule,
    RuleCondition,
    DEFAULT_PRIORITY_BY_MATCH_TYPE,
    PRIORITY_DEFAULT_LABELS,
    PRIORITY_MAX,
    PRIORITY_MIN,
    RuleTag,
    detect_log_type,
    known_log_type_names,
)
from ..fact_service import (
    DUPLICATE_CONDITIONS_ERROR, condition_key_for, conditions_error, conditions_from_payload,
    rule_condition_specs, set_rule_conditions,
)
from ..rule_sets import (
    SHARED_RULE_SET_KEY, invalidate_for_rule_owner, is_rule_restricted, resolve_user_rule_set_key,
)
from ..tagging import (
    auto_tag_rules, implying_tags, parse_tag_ids, selected_tags_for_picker, serialize_tag, tag_implications,
)
from ..rule_test_service import (
    CachedFactCheck,
    build_rule_test_results,
    build_wholelog_rule_test_result,
    pasted_condition_check,
    scan_logs_for_rule_matches,
    scan_logs_for_wholelog_matches,
    wholelog_condition_report,
)
from ..rule_sorts import DEFAULT_RULE_SORT, RULE_SORTS, sort_rules
from ..rule_usage import attach_log_counts, mark_not_counted_yet, without_hits
from ..validators import PayloadValidator
from .guest import deny_guests, is_moderator
from .utils import (
    collect_selected_ids, get_action_scoped_uploads, parse_date_param, redirect_with_return_q, sanitize_return_q,
)


def _priority_choices():
    return [
        (
            str(p),
            f"{p} ({PRIORITY_DEFAULT_LABELS[p]})" if p in PRIORITY_DEFAULT_LABELS else str(p),
        )
        for p in range(PRIORITY_MIN, PRIORITY_MAX + 1)
    ]


def _coerce_priority(raw_value, match_type: str) -> int:
    """Return a clamped priority for the given match_type, or the default if unset/invalid."""
    if raw_value is None or str(raw_value).strip() == '':
        return ClassificationRule.default_priority_for(match_type)
    try:
        value = int(raw_value)
    except (TypeError, ValueError):
        return ClassificationRule.default_priority_for(match_type)
    return max(PRIORITY_MIN, min(PRIORITY_MAX, value))


def _patterns_for(match_type: str, source_text: str, match_unit: str = ClassificationRule.MATCH_UNIT_LINE) -> list:
    """Split source text into rule patterns.

    Script rules are a single multi-line snippet, so the whole blob is one rule.
    Block rules get one rule per block: blocks are separated by blank lines,
    each stored as log_layout.normalize_block_text gives it. Every other
    match type creates one rule per non-empty line.
    """
    if match_type == ClassificationRule.MATCH_SCRIPT:
        return [source_text] if source_text.strip() else []
    if match_unit == ClassificationRule.MATCH_UNIT_BLOCK:
        chunks = re.split(r'\r?\n[ \t]*\r?\n', source_text)
        patterns = []
        for chunk in chunks:
            text = normalize_block_text(chunk)
            if text and text not in patterns:
                patterns.append(text)
        return patterns
    return _split_patterns(source_text)


def _clean_match_unit(match_unit, match_type, whole_log) -> str:
    """The match unit a rule is saved with: block only for per-line matcher
    types (whole-log and script rules test lines)."""
    if (
        match_unit == ClassificationRule.MATCH_UNIT_BLOCK
        and not whole_log
        and match_type != ClassificationRule.MATCH_SCRIPT
    ):
        return ClassificationRule.MATCH_UNIT_BLOCK
    return ClassificationRule.MATCH_UNIT_LINE


def _keep_spor_block(match_unit, match_type, source_text, status) -> str:
    """`match_unit`, but block for a parsed rule whose text reads as a Spor
    block: a Spor entry is read from a whole block only, so as a line rule
    it would never match."""
    if match_unit != ClassificationRule.MATCH_UNIT_LINE or match_type != ClassificationRule.MATCH_PARSED_ENTRY:
        return match_unit
    try:
        parsed = parse_rule_line(source_text, status=status, match_unit=ClassificationRule.MATCH_UNIT_BLOCK)
    except ValueError:
        return match_unit
    if parsed and (parsed.get('entry_type') or '').startswith('spor_'):
        return ClassificationRule.MATCH_UNIT_BLOCK
    return match_unit


def _creatable_match_type_choices(user):
    """Match types a user may author. Only moderators may create script rules."""
    if is_moderator(user):
        return ClassificationRule.MATCH_TYPE_CHOICES
    return [
        (code, label)
        for code, label in ClassificationRule.MATCH_TYPE_CHOICES
        if code != ClassificationRule.MATCH_SCRIPT
    ]


def _whole_log_error(whole_log: bool, status: str, match_type: str) -> str | None:
    """Validate the whole-log flag. Returns an error message, or None if OK.

    Whole-log rules run once against the entire log and surface only as alerts, so
    they are restricted to Alert status and the regex / script match types.
    """
    if not whole_log:
        return None
    if status != ClassificationRule.STATUS_ALERT:
        return 'Whole-log rules must use Alert status.'
    if match_type not in (ClassificationRule.MATCH_REGEX, ClassificationRule.MATCH_SCRIPT):
        return 'Whole-log rules support only regex and script match types.'
    return None


def _color_whole_line_for(color_whole_line: bool, match_type: str,
                          match_unit: str = ClassificationRule.MATCH_UNIT_LINE) -> bool:
    """Only substring, file path and regex line rules can opt into colouring the
    whole analyzer line; every other rule already does (block rules colour the
    whole lines of their block), so the flag is dropped rather than rejected."""
    return (
        bool(color_whole_line)
        and match_type in ClassificationRule.COLOR_WHOLE_LINE_MATCH_TYPES
        and match_unit != ClassificationRule.MATCH_UNIT_BLOCK
    )


def _color_match_for(color_match: bool | None, status: str) -> bool:
    """Only an alert rule can turn its colouring off: every other rule's colour
    shows the verdict. None (no choice made): on."""
    return color_match is None or bool(color_match) or status != ClassificationRule.STATUS_ALERT


def _script_rule_error(match_type: str, source_text: str, user, whole_log: bool = False) -> str | None:
    """Validate a script rule before save. Returns an error message, or None if OK.

    Non-moderators may not author script rules at all. For moderators, the snippet
    must compile, run cleanly on adversarial input, and stay within the time budget.
    Whole-log script rules read their input from the ``log`` variable instead of ``line``.
    """
    if match_type != ClassificationRule.MATCH_SCRIPT:
        return None
    if not is_moderator(user):
        return 'Script rules can only be created by moderators.'
    var_name = 'log' if whole_log else 'line'
    evaluation = script_matcher.evaluate_script(source_text, var_name=var_name)
    if not evaluation['compile_ok']:
        return evaluation['compile_error'] or 'Invalid script.'
    if evaluation['runtime_error']:
        return f"Script failed on test input: {evaluation['runtime_error']}"
    if evaluation['is_slow']:
        return 'Script is too slow on adversarial input and was rejected.'
    return None


def _split_patterns(source_text: str) -> list:
    """Split a textarea blob into individual pattern lines, dropping empties.

    Each non-empty line becomes its own pattern. Trims whitespace per line so
    a trailing \\r on Windows pastes does not produce pseudo-duplicates.
    Preserves order and de-duplicates within the submit.
    """
    seen = set()
    patterns = []
    for raw in source_text.splitlines():
        line = raw.strip()
        if not line or line in seen:
            continue
        seen.add(line)
        patterns.append(line)
    return patterns


def _tag_ids_from_post(request):
    """The tag ids the form posted, or None when it had no tag picker.

    The picker always posts `tags_present`, so a form without one (the token
    API) leaves a rule's tags alone instead of clearing them.
    """
    if not request.POST.get('tags_present'):
        return None
    return parse_tag_ids(request.POST.getlist('tag_ids'))


def _set_rule_tags(rules, tag_ids) -> None:
    """Link every rule in `rules` to exactly the tags in `tag_ids`."""
    through = ClassificationRule.tags.through
    rule_ids = [rule.pk for rule in rules if rule.pk]
    through.objects.filter(classificationrule_id__in=rule_ids).exclude(
        ruletag_id__in=tag_ids,
    ).delete()
    through.objects.bulk_create(
        [through(classificationrule_id=rule_id, ruletag_id=tag_id)
         for rule_id in rule_ids for tag_id in tag_ids],
        ignore_conflicts=True,
    )


def _log_scope_from_post(request) -> tuple:
    """The log type scope picker of a POST: `(scope, error)`.

    `scope` is `(all_log_types, log_types)`, or None when the form has no
    picker (the rule keeps its scope, a new rule gets the default).
    """
    mode = request.POST.get('log_scope')
    if mode is None:
        return None, None
    if mode.strip() == ALL_LOG_TYPES:
        return (True, []), None
    scope, error = normalize_log_type_selection(request.POST.getlist('log_types'))
    if error:
        return None, f'Log types: {error}.'
    return scope, None


def _log_scope_is_default(request) -> bool:
    """The picker's "default" choice was posted (it sends the FRST types
    along): a Spor parsed rule's default is Spor (default_rule_scope)."""
    return (request.POST.get('log_scope') or '').strip() == 'default'


def _spor_default_scope(scope, entry_type):
    """`scope`, or Spor's for a rule of a Spor parsed type whose scope is the
    picker's default: such a rule can only match Spor logs."""
    if (entry_type or '').startswith('spor_'):
        return default_rule_scope(ClassificationRule.MATCH_PARSED_ENTRY, entry_type=entry_type)
    return scope


def _log_scope_from_query(params) -> tuple | None:
    """A scope carried in the add page's query string, or None (default / invalid)."""
    mode = params.get('log_scope')
    if mode == ALL_LOG_TYPES:
        return True, []
    if mode == 'selected':
        scope, error = normalize_log_type_selection(params.getlist('log_types'))
        return None if error else scope
    return None


def _conditions_from_post(request) -> tuple:
    """The conditions block of a POST: `(specs, error)`; specs None when the
    form had no conditions block (the rule keeps its conditions). The editor
    always posts `conditions_present`, like the tag picker's `tags_present`."""
    if not request.POST.get('conditions_present'):
        return None, None
    return conditions_from_payload(request.POST.get('conditions', ''))


def clean_entry_types(raw) -> tuple:
    """`(types, error)` for a parsed-type restriction (only_entry_types): the
    names in spor_extractors.ALL_ENTRY_TYPES order (FRST's, then Spor's), []
    for none."""
    if raw in (None, '', []):
        return [], None
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, list) or not all(isinstance(value, str) for value in raw):
        return [], 'Parsed types must be a list of names.'
    wanted = set(raw)
    unknown = sorted(wanted - set(spor_extractors.ALL_ENTRY_TYPES))
    if unknown:
        return [], f'Unknown parsed type: {", ".join(unknown)}.'
    return [name for name in spor_extractors.ALL_ENTRY_TYPES if name in wanted], None


def entry_types_from_post(request) -> tuple:
    """The advanced "only on lines parsed as" checkboxes: `(types, error)`;
    types None when the form has none (the token API:
    keep the rule's own)."""
    if not request.POST.get('only_entry_types_present'):
        return None, None
    return clean_entry_types(request.POST.getlist('only_entry_types'))


def entry_type_choices():
    """(value, label) of every parsed type a rule can be restricted to."""
    return [(name, name.replace('_', ' ')) for name in spor_extractors.ALL_ENTRY_TYPES]


def entry_type_groups():
    """[(group label, [(value, label)])]: the parsed types by log, FRST's first."""
    return [
        ('FRST', [(name, name.replace('_', ' ')) for name in frst_extractors.ENTRY_TYPES]),
        ('Spor', [(name, name.removeprefix('spor_').replace('_', ' ')) for name in spor_extractors.SPOR_ENTRY_TYPES]),
    ]


def _match_unit_from_post(request):
    """The "matches a line / a block" choice, or None when the form has none
    (the token API: keep the rule's)."""
    value = request.POST.get('match_unit')
    if value is None:
        return None
    return ClassificationRule.MATCH_UNIT_BLOCK if value == ClassificationRule.MATCH_UNIT_BLOCK else ClassificationRule.MATCH_UNIT_LINE


def _color_match_from_post(request) -> bool | None:
    """The colouring choice of an alert rule. An unticked checkbox is absent from
    a POST, so the form says that it has one; None for a form without it."""
    if 'color_match_present' not in request.POST:
        return None
    return request.POST.get('color_match') == 'on'


def _rule_form_from_post(request) -> dict:
    """Read the shared rule-form fields out of a POST."""
    log_scope, log_scope_error = _log_scope_from_post(request)
    conditions, conditions_problem = _conditions_from_post(request)
    only_entry_types, entry_types_problem = entry_types_from_post(request)
    return {
        'log_scope': log_scope,
        'log_scope_error': log_scope_error,
        'log_scope_default': _log_scope_is_default(request),
        'conditions': conditions,
        'conditions_error': conditions_problem,
        'only_entry_types': only_entry_types,
        'only_entry_types_error': entry_types_problem,
        'tag_ids': _tag_ids_from_post(request),
        'status': request.POST.get('status', '').strip(),
        'match_type': request.POST.get('match_type', '').strip(),
        'source_text': request.POST.get('source_text', '').strip(),
        'description': request.POST.get('description', '').strip(),
        'is_enabled': request.POST.get('is_enabled') == 'on',
        'whole_log': request.POST.get('whole_log') == 'on',
        'color_whole_line': request.POST.get('color_whole_line') == 'on',
        'color_match': _color_match_from_post(request),
        'match_unit': _match_unit_from_post(request),
        # Kept as a string: the template selects an option with `form_priority == value`
        # against the str-keyed `_priority_choices()`, and an int would never compare
        # equal -- leaving the select unselected and letting the page's JS overwrite
        # the rule's hand-tuned priority with the match-type default.
        'priority': request.POST.get('priority', '').strip(),
    }


def _rule_form_from_rule(rule) -> dict:
    """Form state for an existing rule. See _rule_form_from_post on the priority str."""
    return {
        'log_scope': (rule.all_log_types, list(rule.log_types or [])),
        'log_scope_error': None,
        # None: keep the rule's conditions (the form shows them, see _rule_form_context).
        'conditions': None,
        'conditions_error': None,
        'only_entry_types': list(rule.only_entry_types or []),
        'only_entry_types_error': None,
        'tag_ids': list(rule.tags.values_list('pk', flat=True)),
        'status': rule.status,
        'match_type': rule.match_type,
        'source_text': rule.source_text,
        'description': rule.description,
        'is_enabled': rule.is_enabled,
        'whole_log': rule.whole_log,
        'color_whole_line': rule.color_whole_line,
        'color_match': rule.color_match,
        'match_unit': rule.match_unit,
        'priority': '' if rule.priority is None else str(rule.priority),
    }


def _warn_about_unassignable_values(request, rule) -> None:
    """Warn when a rule holds a status or match type the current user cannot assign.

    The form offers only what a user may author, so such a value has no option to
    select, the browser falls back to the first one, and saving would rewrite the
    rule. These values should not occur -- `?` rules in particular are not supposed
    to exist -- so the editor says so out loud rather than quietly offering them.
    """
    if rule.status not in dict(ClassificationRule.CREATABLE_STATUS_CHOICES):
        label = dict(ClassificationRule.STATUS_CHOICES).get(rule.status, rule.status)
        messages.warning(
            request,
            f'This rule has status "{rule.status} - {label}", which cannot be '
            f'assigned here. Saving will change it to the status shown below.',
        )
    if rule.match_type not in dict(_creatable_match_type_choices(request.user)):
        label = dict(ClassificationRule.MATCH_TYPE_CHOICES).get(
            rule.match_type, rule.match_type
        )
        messages.warning(
            request,
            f'This rule has match type "{label}", which you cannot assign. '
            f'Saving will change it to the match type shown below.',
        )


def _assign_parsed_metadata(rule, form: dict) -> None:
    """Refresh the parsed metadata columns from the rule's current source text.

    Every field is assigned, including the empty ones, so changing a filepath rule's
    path does not leave the previous `normalized_filepath` behind still matching the
    old path. Same field set and semantics as the `reparse_rules` command.
    """
    parsed = parse_rule_line(
        form['source_text'], status=form['status'], match_unit=form.get('match_unit') or ClassificationRule.MATCH_UNIT_LINE,
    )
    if parsed and form['match_type'] in (
        ClassificationRule.MATCH_PARSED_ENTRY, ClassificationRule.MATCH_FILEPATH
    ):
        parsed['match_type'] = form['match_type']
    for field in REPARSE_FIELDS:
        if parsed is None:
            blank = False if field in ('file_not_signed', 'is_hidden') else ''
            setattr(rule, field, blank)
        else:
            setattr(rule, field, parsed.get(field))


def _rule_id_from_query(query: str) -> int | None:
    """The rule id a search names ("27617" or "#27617"), or None."""
    digits = query.strip().removeprefix('#').strip()
    if not digits.isdigit() or not digits.isascii():
        return None
    return int(digits)


def _editable_rules(rules, user):
    """The rules (or fact rules) of `rules` that `user` may edit and delete:
    their own, or all of them for a superuser."""
    return rules if user.is_superuser else rules.filter(owner=user)


def _rule_for_editor_or_404(request, pk):
    """The rule `request.user` may edit (_editable_rules). It keeps its owner
    either way."""
    rules = ClassificationRule.objects.select_related('owner', 'owner__fenris_profile')
    return get_object_or_404(_editable_rules(rules, request.user), pk=pk)


# The rules page's checkbox values are "<kind>-<pk>": rules and fact rules are
# separate tables, so their ids overlap.
_SELECTABLE_RULE_MODELS = {'rule': ClassificationRule, 'fact': FactRule}


def _compile_rule_search(pattern) -> tuple:
    """`(compiled, error)` for the rules page's regex search: case-insensitive,
    ^ and $ at each line (block and script rules have several). Only patterns
    re2 runs in linear time, since every rule's text is searched."""
    compiled = regex_engine.compile(pattern, ignore_case=True, multiline=True, fallback=False)
    if compiled is None:
        try:
            re.compile(pattern)
        except re.error as error:
            return None, f'Invalid regex: {error}.'
        return None, 'This regex uses constructs the search does not support (lookahead, lookbehind or backreferences).'
    if not regex_engine.RE2_AVAILABLE and evaluate_regex_pattern(pattern)['is_slow']:
        return None, 'This regex is too slow to run against every rule.'
    return compiled, None


def _pks_matching_regex(queryset, compiled, *fields) -> list:
    """The pks of the rows of `queryset` where `compiled` is found in one of the text `fields`.
    Forms post line breaks as \\r\\n, which $ would not match before."""
    return [
        pk for pk, *texts in queryset.order_by().values_list('pk', *fields)
        if any(compiled.search(text.replace('\r\n', '\n')) for text in texts if text)
    ]


def _other_rule_owners(user) -> list:
    """The names of the users other than `user` who own rules or fact rules."""
    return list(
        User.objects.exclude(pk=user.pk)
        .filter(
            Exists(ClassificationRule.objects.filter(owner=OuterRef('pk')))
            | Exists(FactRule.objects.filter(owner=OuterRef('pk')))
        )
        .order_by('username').values_list('username', flat=True)
    )


def _selectable_rule_ids(rules, fact_rules, user) -> list:
    """The checkbox values of every rule and fact rule in the two querysets
    that `user` may delete."""
    return [
        f'{kind}-{pk}'
        for kind, queryset in (('rule', rules), ('fact', fact_rules))
        for pk in _editable_rules(queryset, user).order_by().values_list('pk', flat=True)
    ]


def _delete_selected_rules(selected, user) -> int:
    """Delete the rules and fact rules named by the checkbox values in
    `selected`; returns how many. Values that are malformed, already deleted
    or not `user`'s to delete are left alone."""
    pks_by_kind = {kind: set() for kind in _SELECTABLE_RULE_MODELS}
    for value in selected:
        match = re.fullmatch(r'([a-z]+)-([0-9]{1,18})', value)
        if match and match[1] in pks_by_kind:
            pks_by_kind[match[1]].add(int(match[2]))
    deleted = 0
    owner_ids = set()
    with transaction.atomic():
        for kind, model in _SELECTABLE_RULE_MODELS.items():
            rules = _editable_rules(model.objects.filter(pk__in=pks_by_kind[kind]), user)
            owner_ids.update(rules.order_by().values_list('owner_id', flat=True).distinct())
            # delete() also counts cascaded rows (tags, conditions, log hits).
            deleted += rules.delete()[1].get(model._meta.label, 0)
    for owner in User.objects.filter(pk__in=owner_ids).select_related('fenris_profile'):
        invalidate_for_rule_owner(owner)
    return deleted


def _apply_rule_edit(rule, form: dict, user) -> str | None:
    """Validate and save an edit to one rule. Returns an error message, or None.

    Shared by the full-page editor and the token API so the two cannot drift.
    `source_text` is a single value -- never split per line -- so a
    script rule keeps its newlines and one rule in stays one rule out.

    `user` is the editor and decides what may be authored (script rules). The
    duplicate check and cache invalidation follow the rule's owner, who differs
    from the editor when a superuser edits another helper's rule via the API.
    """
    priority = _coerce_priority(form['priority'], form['match_type'])
    script_error = _script_rule_error(
        form['match_type'], form['source_text'], user, form['whole_log']
    )
    whole_log_error = _whole_log_error(form['whole_log'], form['status'], form['match_type'])
    # A form without the choice (the token API) keeps the rule's unit.
    match_unit = _clean_match_unit(
        form.get('match_unit') if form.get('match_unit') is not None else rule.match_unit,
        form['match_type'], form['whole_log'],
    )
    match_unit = _keep_spor_block(match_unit, form['match_type'], form['source_text'], form['status'])
    if match_unit == ClassificationRule.MATCH_UNIT_BLOCK:
        form = {**form, 'source_text': normalize_block_text(form['source_text'])}
    form = {**form, 'match_unit': match_unit}

    if not form['source_text']:
        return 'Rule source text is required.'
    if form['status'] not in dict(ClassificationRule.CREATABLE_STATUS_CHOICES):
        return 'Invalid status.'
    if form['match_type'] not in dict(ClassificationRule.MATCH_TYPE_CHOICES):
        return 'Invalid match type.'
    # An edit saves one rule, so line breaks would be stored inside a single
    # source_text and that rule would then never match a real log line. Script
    # rules are a genuine multi-line snippet and block rules hold the lines of
    # a block, so both are exempt.
    if form['match_type'] != ClassificationRule.MATCH_SCRIPT and match_unit != ClassificationRule.MATCH_UNIT_BLOCK and (
        '\n' in form['source_text'] or '\r' in form['source_text']
    ):
        return (
            'A line rule matches a single line. Remove the line breaks, match a '
            'block instead, or use "add rule" to create one rule per line.'
        )
    if whole_log_error:
        return whole_log_error
    if script_error:
        return script_error
    if form.get('log_scope_error'):
        return form['log_scope_error']
    if form.get('conditions_error'):
        return form['conditions_error']
    if form.get('only_entry_types_error'):
        return form['only_entry_types_error']

    # Conditions are an advanced option: a form without them (the token API)
    # keeps the rule's own, which must still suit it.
    new_conditions = form.get('conditions')
    conditions = new_conditions if new_conditions is not None else rule_condition_specs(rule)
    if conditions:
        problem = conditions_error(conditions, whole_log=form['whole_log'])
        if problem:
            return problem
    condition_key = condition_key_for(conditions)

    duplicate = ClassificationRule.objects.filter(
        owner_id=rule.owner_id, status=form['status'], match_type=form['match_type'],
        source_text=form['source_text'], whole_log=form['whole_log'], condition_key=condition_key,
        match_unit=match_unit,
    ).exclude(pk=rule.pk).exists()
    if duplicate:
        if condition_key:
            return DUPLICATE_CONDITIONS_ERROR
        return 'A rule with this status, match type, and source text already exists.'

    rule.status = form['status']
    rule.match_type = form['match_type']
    rule.source_text = form['source_text']
    rule.description = form['description']
    rule.is_enabled = form['is_enabled']
    rule.priority = priority
    rule.whole_log = form['whole_log']
    rule.color_whole_line = _color_whole_line_for(form['color_whole_line'], form['match_type'], match_unit)
    color_match = form.get('color_match')
    rule.color_match = _color_match_for(rule.color_match if color_match is None else color_match, form['status'])
    rule.match_unit = match_unit
    if form.get('only_entry_types') is not None:
        rule.only_entry_types = list(form['only_entry_types'])
    # Nor a parsed type.
    if form['whole_log']:
        rule.only_entry_types = []
    _assign_parsed_metadata(rule, form)
    scope_fields = []
    log_scope = form.get('log_scope')
    if log_scope is not None and form.get('log_scope_default') and rule.match_type == ClassificationRule.MATCH_PARSED_ENTRY:
        log_scope = _spor_default_scope(log_scope, rule.entry_type)
    if log_scope is not None:
        rule.all_log_types, rule.log_types = log_scope[0], list(log_scope[1])
        scope_fields = ['all_log_types', 'log_types']
    # Saved with the rest, so the rule never passes through an identity
    # (new text, old conditions) that another rule may have. The key encodes
    # the conditions exactly, so an unchanged key means unchanged conditions.
    conditions_changed = new_conditions is not None and rule.condition_key != condition_key
    rule.condition_key = condition_key
    try:
        # One transaction: a failed condition write must not leave the rule
        # with a condition_key its RuleCondition rows do not match.
        with transaction.atomic():
            rule.save(update_fields=[
                'status', 'match_type', 'source_text', 'description', 'is_enabled', 'priority',
                'whole_log', 'color_whole_line', 'color_match', 'match_unit', 'only_entry_types', *scope_fields, *REPARSE_FIELDS,
                'condition_key', 'updated_at',
            ])
            if conditions_changed:
                set_rule_conditions(rule, new_conditions)
    except ValueError as error:
        return str(error)
    # The tags shown are looked up when an analysis is served, but fact tag
    # sources and tag conditions read a rule's tags from the rule buckets:
    # the invalidation below must stay after this.
    if form.get('tag_ids') is not None:
        _set_rule_tags([rule], form['tag_ids'])
    invalidate_for_rule_owner(rule.owner)
    return None


def _rule_form_context(user, form: dict, *, editing: bool, return_q: str = '', rule=None) -> dict:
    """Context for add_rule.html, which serves both the add page and the editor."""
    cancel_url = reverse('rules')
    if return_q:
        cancel_url = f"{cancel_url}?{return_q}"

    tag_ids = form.get('tag_ids')
    if tag_ids is None:
        tag_ids = list(rule.tags.values_list('pk', flat=True)) if rule else []
    tags_by_id = {tag.pk: tag for tag in RuleTag.objects.filter(pk__in=tag_ids).select_related('category')}

    log_scope = form.get('log_scope') or default_rule_scope(form['match_type'])
    log_type_choices = known_log_type_names()
    # A stored type no longer defined anywhere stays checked (saving keeps it), with a warning.
    unknown_log_types = [name for name in log_scope[1] if name not in log_type_choices]

    counted = (
        mark_not_counted_yet(attach_log_counts([rule]))[0]
        if isinstance(rule, ClassificationRule) and rule.pk else None
    )

    return {
        'unknown_log_types': unknown_log_types,
        # Logs the rule decides, as last analyzed (None on the add page and for fact rules).
        'rule_log_count': counted.log_count if counted else None,
        'rule_not_counted_yet': bool(counted and counted.not_counted_yet),
        # For RuleForm.createLogScopePicker (json_script in add_rule.html).
        'log_scope_picker': {
            'choices': log_type_choices + unknown_log_types,
            'value': scope_payload(*log_scope),
            'unknown': unknown_log_types,
            'defaults': list(DEFAULT_RULE_LOG_TYPES),
            # The user's own pick (a re-shown POST, or a kept query) is not overridden by match type changes.
            'chosen': form.get('log_scope') is not None,
            # A refused scope re-renders the form; the editor opens the tab holding it.
            'error': bool(form.get('log_scope_error')),
        },
        'log_preview_scope_text': _log_preview_scope_text(_log_preview_log_types(scope_payload(*log_scope))),
        'form_tags_json': [serialize_tag(tags_by_id[pk]) for pk in tag_ids if pk in tags_by_id],
        'editing': editing,
        'rule': rule,
        'return_q': return_q,
        'cancel_url': cancel_url,
        'status_choices': ClassificationRule.STATUS_CHOICES,
        'creatable_status_choices': ClassificationRule.CREATABLE_STATUS_CHOICES,
        'match_type_choices': ClassificationRule.MATCH_TYPE_CHOICES,
        'creatable_match_type_choices': _creatable_match_type_choices(user),
        'form_status': form['status'],
        'form_match_type': form['match_type'],
        'form_source_text': form['source_text'],
        'form_description': form['description'],
        'form_priority': form['priority'],
        'form_whole_log': form['whole_log'],
        'form_color_whole_line': form['color_whole_line'],
        # None (a POST without the choice): the rule's own.
        'form_color_match': (
            form.get('color_match') if form.get('color_match') is not None else getattr(rule, 'color_match', True)
        ),
        # None (a POST without the choice): the rule's own.
        'form_match_unit': (
            form.get('match_unit') if form.get('match_unit') is not None
            else rule.match_unit if isinstance(rule, ClassificationRule) else ClassificationRule.MATCH_UNIT_LINE
        ),
        # Same for the parsed types; a fact rule has them too.
        'form_only_entry_types': (
            form.get('only_entry_types') if form.get('only_entry_types') is not None
            else list(getattr(rule, 'only_entry_types', None) or [])
        ),
        'entry_type_choices': entry_type_choices(),
        'entry_type_groups': entry_type_groups(),
        'form_is_enabled': form['is_enabled'],
        'default_priority_by_match_type': DEFAULT_PRIORITY_BY_MATCH_TYPE,
        'default_priority_by_match_type_json': json.dumps(DEFAULT_PRIORITY_BY_MATCH_TYPE),
        'priority_min': PRIORITY_MIN,
        'priority_max': PRIORITY_MAX,
        'priority_choices': _priority_choices(),
        'log_preview_max_logs': LOG_PREVIEW_MAX_LOGS,
        **_fact_mode_context(form, editing=editing, rule=rule),
        **_conditions_context(form, rule=rule),
    }


def _conditions_context(form: dict, *, rule=None) -> dict:
    """The conditions block of add_rule.html (advanced options): the
    conditions to show and the facts and tags to pick from. Fact rules have none."""
    conditions = form.get('conditions')
    if conditions is None:
        conditions = rule_condition_specs(rule) if isinstance(rule, ClassificationRule) else []
    return {
        'conditions_offered': not isinstance(rule, FactRule),
        'conditions_data': {
            'conditions': [
                {'fact_id': spec.fact_id, 'tag_id': spec.tag_id, 'polarity': spec.polarity, 'scope': spec.scope}
                for spec in conditions
            ],
            'facts': [{'id': pk, 'name': name} for pk, name in Fact.objects.order_by('name').values_list('pk', 'name')],
            'tags': [
                {'id': pk, 'name': name}
                for pk, name in RuleTag.objects.order_by(Lower('name')).values_list('pk', 'name')
            ],
            'polarities': [{'value': v, 'label': label} for v, label in RuleCondition.POLARITY_CHOICES],
            'scopes': [{'value': v, 'label': label} for v, label in RuleCondition.SCOPE_CHOICES],
            'max': RuleCondition.MAX_PER_RULE,
        },
        'has_conditions': bool(conditions),
    }


def _fact_mode_context(form: dict, *, editing: bool, rule=None) -> dict:
    """The "fact" choice in add_rule.html's status dropdown (records a fact
    instead of setting a status): offered when adding, the only choice when
    editing a fact rule. Editing a classification rule never shows it."""
    from .facts import FACT_STATUS_VALUE

    is_fact_rule = isinstance(rule, FactRule)
    offered = is_fact_rule or not editing
    return {
        'fact_status_value': FACT_STATUS_VALUE,
        'fact_mode_offered': offered,
        'fact_mode_locked': is_fact_rule,
        'fact_choices': list(Fact.objects.order_by('name').only('pk', 'name')) if offered else [],
        'form_record_fact': is_fact_rule or bool(form.get('record_fact')),
        'form_fact_id': form.get('fact_id') or '',
        'form_new_fact_name': form.get('new_fact_name') or '',
        'fact_name_max_length': Fact.NAME_MAX_LENGTH,
    }


def _owned_rule_id(raw, user):
    """Coerce a caller-supplied rule id, keeping it only if `user` owns that rule."""
    if raw is None or raw == '':
        return None
    try:
        rule_id = int(raw)
    except (TypeError, ValueError):
        return None
    if not ClassificationRule.objects.filter(pk=rule_id, owner=user).exists():
        return None
    return rule_id


def _format_skipped(skipped: list, limit: int = 5) -> str:
    """Format a short summary of skipped patterns for a user-facing message."""
    if not skipped:
        return ''
    shown = skipped[:limit]
    parts = ', '.join(repr(s) for s in shown)
    if len(skipped) > limit:
        parts += f', … and {len(skipped) - limit} more'
    return parts


@login_required
@require_http_methods(["GET", "POST"])
def rules_view(request):
    """Manage classification rules: create, edit, delete, view others'."""
    STATUS_MAP = dict(ClassificationRule.STATUS_CHOICES)
    MATCH_TYPE_MAP = dict(ClassificationRule.MATCH_TYPE_CHOICES)

    if request.method == 'POST':
        action = request.POST.get('action', '')

        if action == 'create':
            log_scope, log_scope_error = _log_scope_from_post(request)
            if log_scope_error:
                messages.error(request, log_scope_error)
                return redirect('rules')
            created, skipped, error = create_rules(
                request.user,
                status=request.POST.get('status', '').strip(),
                match_type=request.POST.get('match_type', '').strip(),
                source_text=request.POST.get('source_text', '').strip(),
                description=request.POST.get('description', '').strip(),
                raw_priority=request.POST.get('priority', '').strip(),
                whole_log=request.POST.get('whole_log') == 'on',
                color_whole_line=request.POST.get('color_whole_line') == 'on',
                color_match=_color_match_from_post(request),
                tag_ids=_tag_ids_from_post(request),
                source_name=f'web-rules:{request.user.username}',
                log_scope=log_scope,
            )
            if error:
                messages.error(request, error)
            else:
                _report_created_rules(request, created, skipped)
            return redirect('rules')

        if action == 'delete':
            pk = request.POST.get('pk', '').strip()
            rule = _rule_for_editor_or_404(request, pk)
            owner = rule.owner
            rule.delete()
            invalidate_for_rule_owner(owner)
            messages.success(request, 'Rule deleted.')
            return redirect_with_return_q('rules', request.POST.get('return_q', ''))

        if action == 'delete_selected':
            selected = collect_selected_ids(request.POST, 'selected_rules')
            if not selected:
                messages.error(request, 'Select at least one rule to delete.')
            else:
                deleted = _delete_selected_rules(selected, request.user)
                skipped = len(selected) - deleted
                if deleted:
                    messages.success(request, f'{deleted} rule{"" if deleted == 1 else "s"} deleted.')
                if skipped:
                    messages.warning(
                        request,
                        f'{skipped} selected rule{"" if skipped == 1 else "s"} skipped: already deleted or not yours.',
                    )
            return redirect_with_return_q('rules', request.POST.get('return_q', ''))

        if action == 'toggle':
            pk = request.POST.get('pk', '').strip()
            rule = _rule_for_editor_or_404(request, pk)
            rule.is_enabled = not rule.is_enabled
            rule.save(update_fields=['is_enabled', 'updated_at'])
            invalidate_for_rule_owner(rule.owner)
            label = 'enabled' if rule.is_enabled else 'disabled'
            messages.success(request, f'Rule {label}.')
            return redirect_with_return_q('rules', request.POST.get('return_q', ''))

    filter_mode = request.GET.get('filter', 'own')
    filter_status = request.GET.get('status', '')
    filter_match = request.GET.get('match', '')
    search_q = request.GET.get('q', '').strip()
    search_mode = request.GET.get('search_mode', 'text')
    if search_mode not in ('text', 'regex', 'line', 'id'):
        search_mode = 'text'
    if search_mode == 'regex' and search_q:
        # Spaces at its ends are part of a regex.
        search_q = request.GET['q']
    sort = request.GET.get('sort', DEFAULT_RULE_SORT)
    if sort not in RULE_SORTS:
        sort = DEFAULT_RULE_SORT
    # `usage=unused`: only rules that decide no log (as last analyzed).
    filter_usage = 'unused' if request.GET.get('usage') == 'unused' else ''

    # A helper training with their own rules sees only those: no owner
    # select, and an id search finds only their own rules.
    restricted = is_rule_restricted(request.user)
    if restricted:
        filter_mode = 'own'
    # The other helpers with rules, for the owner select ("my rules" covers the user).
    rule_owners = [] if restricted else _other_rule_owners(request.user)
    if filter_mode == 'all':
        owner_q = Q()
    elif filter_mode == 'others':
        owner_q = ~Q(owner=request.user)
    elif filter_mode in ('own', request.user.username) or not User.objects.filter(username=filter_mode).exists():
        filter_mode = 'own'
        owner_q = Q(owner=request.user)
    else:
        owner_q = Q(owner__username=filter_mode)
        if filter_mode not in rule_owners:
            # Their last rule was just deleted: still the filter in use.
            rule_owners = sorted([*rule_owners, filter_mode])
    rules = ClassificationRule.objects.select_related('owner', 'owner__fenris_profile')
    # The id search ("27617" or "#27617") finds that rule whoever owns it -- ids
    # come up in the MCP API and analyzer tooltips, and the owner filter should
    # not hide the one rule asked for. Text search does not look at ids.
    id_search = search_mode == 'id' and bool(search_q)
    search_rule_id = _rule_id_from_query(search_q) if id_search else None
    if not id_search or restricted:
        rules = rules.filter(owner_q)

    # Rules must carry every picked tag. `tag` is the older single-tag param,
    # still used by bookmarks; it is folded into `tags`.
    filter_tag_ids = parse_tag_ids(request.GET.getlist('tags') + request.GET.getlist('tag'))
    # A rule carries a tag through its own tags or one implying it (a family
    # tag implying a malware type). A subquery per tag, so no duplicates.
    if filter_tag_ids:
        sources = implying_tags(filter_tag_ids, tag_implications())
        for tag_id in filter_tag_ids:
            rules = rules.filter(pk__in=ClassificationRule.tags.through.objects.filter(
                ruletag_id__in=sources[tag_id],
            ).values('classificationrule_id'))
    # Conditions for the "view" dialog's details (partials/rule_details.html).
    rules = rules.prefetch_related('tags', 'conditions__fact', 'conditions__tag')
    selected_tags = selected_tags_for_picker(filter_tag_ids)

    filter_priority = request.GET.get('priority', '').strip()
    if filter_priority.isdigit() and PRIORITY_MIN <= int(filter_priority) <= PRIORITY_MAX:
        filter_priority = str(int(filter_priority))
        rules = rules.filter(priority=int(filter_priority))
    else:
        filter_priority = ''

    # Creation date range, both days included; one end may be open.
    created_from = parse_date_param(request.GET.get('created_from'))
    created_to = parse_date_param(request.GET.get('created_to'))
    if created_from and created_to and created_from > created_to:
        created_from, created_to = created_to, created_from
    created_q = Q()
    if created_from:
        created_q &= Q(created_at__date__gte=created_from)
    if created_to:
        created_q &= Q(created_at__date__lte=created_to)
    rules = rules.filter(created_q)

    # Appended to the clear and pagination links so they keep these filters.
    extra_filter_params = [('tags', tag_id) for tag_id in filter_tag_ids]
    if filter_priority:
        extra_filter_params.append(('priority', filter_priority))
    if filter_usage:
        rules = without_hits(rules)
        extra_filter_params.append(('usage', filter_usage))
    # "clear" empties the search form: the text and the dates.
    clear_filter_query = ('&' + urlencode(extra_filter_params)) if extra_filter_params else ''
    for name, day in (('created_from', created_from), ('created_to', created_to)):
        if day:
            extra_filter_params.append((name, day.isoformat()))
    extra_filter_query = ('&' + urlencode(extra_filter_params)) if extra_filter_params else ''

    from .facts import FACT_STATUS_VALUE

    # Fact rules are listed with the rules, unless a filter only rules have
    # is set (a status, tags, a priority, a rule id, usage, the usage sort:
    # fact rules decide no lines); "fact rules" in the status filter lists only them.
    show_fact_rules = (
        filter_status in ('', FACT_STATUS_VALUE) and not filter_tag_ids and not filter_priority and not id_search
        and not filter_usage
        and not (sort == 'usage' and not search_q and filter_status != FACT_STATUS_VALUE)
    )
    fact_rules = FactRule.objects.select_related('owner', 'fact').filter(owner_q, created_q) if show_fact_rules \
        else FactRule.objects.none()
    if filter_status == FACT_STATUS_VALUE:
        rules = rules.none()
    elif filter_status and filter_status in dict(ClassificationRule.STATUS_CHOICES):
        rules = rules.filter(status=filter_status)
    else:
        filter_status = ''
    if filter_match and filter_match in dict(ClassificationRule.MATCH_TYPE_CHOICES):
        rules = rules.filter(match_type=filter_match)
        fact_rules = fact_rules.filter(match_type=filter_match)
    merge_key = None
    counted_rules = None
    search_error = None
    if search_q:
        if search_mode == 'line':
            line_key = resolve_user_rule_set_key(request.user) if restricted else SHARED_RULE_SET_KEY
            inspection = inspect_line_matches(search_q, rule_set_key=line_key)
            ordered_ids = []
            seen = set()
            for m in inspection['matches'] + inspection['shadowed_matches'] + inspection['alert_matches']:
                if m['id'] not in seen:
                    ordered_ids.append(m['id'])
                    seen.add(m['id'])
            rules = rules.filter(id__in=ordered_ids).order_by(
                Case(*[When(id=rid, then=pos) for pos, rid in enumerate(ordered_ids)])
            )
            fact_rules = fact_rules.filter(
                id__in=fact_rule_ids_matching_line(search_q, line_key),
            ).order_by('-updated_at')
        elif search_mode == 'id':
            rules = rules.filter(pk=search_rule_id) if search_rule_id is not None else rules.none()
        elif search_mode == 'regex':
            # The fields the text search looks in.
            compiled, search_error = _compile_rule_search(search_q)
            if search_error:
                rules, fact_rules = rules.none(), fact_rules.none()
            else:
                rules = rules.filter(pk__in=_pks_matching_regex(rules, compiled, 'source_text', 'description'))
                fact_rules = fact_rules.filter(
                    pk__in=_pks_matching_regex(fact_rules, compiled, 'source_text', 'description', 'fact__name'),
                ).order_by('-updated_at')
        else:
            rules = rules.filter(Q(source_text__icontains=search_q) | Q(description__icontains=search_q))
            fact_rules = fact_rules.filter(
                Q(source_text__icontains=search_q) | Q(description__icontains=search_q)
                | Q(fact__name__icontains=search_q)
            ).order_by('-updated_at')
    else:
        if sort == 'usage' and not filter_usage:
            # Paged by the count of the rules without the usage annotation.
            counted_rules = rules
        rules = sort_rules(rules, sort)
        fields = RULE_SORTS[sort]
        if fields in (('-updated_at',), ('-created_at',)):
            # Newest first by a date fact rules have too: both lists are merged by it.
            fact_rules = fact_rules.order_by(fields[0], 'pk')
            merge_key = fields[0].lstrip('-')
        else:
            fact_rules = fact_rules.order_by('match_type', 'source_text', 'pk')

    # "select all matching": the ids behind this list, from the same filters.
    if request.GET.get('select') == 'all':
        listed = rules if counted_rules is None else counted_rules
        return JsonResponse({'ids': _selectable_rule_ids(listed, fact_rules, request.user)})

    paginator = Paginator(_MixedRules(rules, fact_rules, merge_key, counted_rules), 12)
    page_obj = paginator.get_page(request.GET.get('page'))
    # How many logs each listed rule decides (one query per rule set on the page).
    mark_not_counted_yet(attach_log_counts(rule for rule in page_obj.object_list if not rule.is_fact_rule))

    context = {
        'page_obj': page_obj,
        'filter_mode': filter_mode,
        # The owner select: (`filter` value, label), then each helper with rules.
        'owner_choices': [
            ('own', 'my rules'), ('all', 'all rules'), ('others', "others' rules"),
            *((username, username) for username in rule_owners),
        ],
        'rules_restricted': restricted,
        # An id search ignores the owner filter, so it can list own rules under any.
        'can_bulk_delete': request.user.is_superuser or filter_mode in ('own', 'all') or id_search,
        # Every listed rule is the user's to delete: "select all matching" can say how many.
        'all_listed_deletable': (
            request.user.is_superuser or restricted or (filter_mode == 'own' and not id_search)
        ),
        'filter_status': filter_status,
        'filter_match': filter_match,
        'selected_tags': selected_tags,
        'filter_priority': filter_priority,
        'filter_usage': filter_usage,
        'filter_created_from': created_from.isoformat() if created_from else '',
        'filter_created_to': created_to.isoformat() if created_to else '',
        'extra_filter_query': extra_filter_query,
        'clear_filter_query': clear_filter_query,
        # Anything "clear all" would reset.
        'any_filter_set': bool(
            filter_mode != 'own' or filter_status or filter_match or search_q or extra_filter_query
            or sort != DEFAULT_RULE_SORT
        ),
        'tag_filter_title': 'only rules that have every selected tag',
        'search_q': search_q,
        'search_mode': search_mode,
        'search_error': search_error,
        'sort': sort,
        'current_query_string': request.GET.urlencode(),
        'status_choices': ClassificationRule.STATUS_CHOICES,
        'fact_status_value': FACT_STATUS_VALUE,
        'match_type_choices': ClassificationRule.MATCH_TYPE_CHOICES,
        'status_map': STATUS_MAP,
        'match_type_map': MATCH_TYPE_MAP,
        'priority_choices': _priority_choices(),
    }
    return render(request, 'rules.html', context)


class _MixedRules:
    """Rules and fact rules as one list for the rules page's paginator: merged
    by `merge_key` (a date field both have, newest first), or rules first and
    fact rules after them (sorts only rules have, line search)."""

    def __init__(self, rules, fact_rules, merge_key=None, counted_rules=None):
        self.rules = rules
        self.fact_rules = fact_rules
        self.merge_key = merge_key
        # The same rules without costly annotations, for counting (the usage sort's).
        self.counted_rules = rules if counted_rules is None else counted_rules
        self._counts = None

    def _rule_counts(self):
        if self._counts is None:
            self._counts = (self.counted_rules.count(), self.fact_rules.count())
        return self._counts

    def count(self):
        return sum(self._rule_counts())

    def __len__(self):
        return self.count()

    def __getitem__(self, item):
        if not isinstance(item, slice):
            raise TypeError('only slices')
        start, stop = item.start or 0, item.stop if item.stop is not None else self.count()
        if self.merge_key is None:
            rule_count = self._rule_counts()[0]
            head = list(self.rules[start:min(stop, rule_count)]) if start < rule_count else []
            tail_start, tail_stop = max(start - rule_count, 0), max(stop - rule_count, 0)
            tail = list(self.fact_rules[tail_start:tail_stop]) if tail_stop > tail_start else []
            return head + tail
        # Both lists are sorted newest first: the first `stop` of each hold the page.
        merged = heapq.merge(
            self.rules[:stop], self.fact_rules[:stop],
            key=lambda rule: getattr(rule, self.merge_key), reverse=True,
        )
        return list(merged)[start:stop]


def create_rules(user, *, status, match_type, source_text, description='', raw_priority='',
                 whole_log=False, color_whole_line=False, tag_ids=None, source_name='',
                 log_scope=None, conditions=None, match_unit=ClassificationRule.MATCH_UNIT_LINE,
                 only_entry_types=None, log_scope_default=False, color_match=True):
    """Validate and create rules for `user`, one per line of `source_text` (a script rule stays one).

    Returns ``(created, skipped, error)``: the new rules, the patterns skipped
    as duplicates of the user's existing rules, and an error message (nothing
    created) or None. `tag_ids` None leaves the tags to auto-apply; a list
    becomes the new rules' tags. `log_scope` is `(all_log_types, log_types)`;
    None gives the match type's default (log_types.default_rule_scope).
    `conditions` (fact_service.ConditionSpec list, advanced) makes them
    conditional rules; `match_unit` "block" makes them test whole blocks
    (one rule per block of `source_text`, blocks separated by blank lines);
    `only_entry_types` (advanced) limits them to lines parsed as those types.
    Shared by the add-rule page and the token API.
    """
    conditions = list(conditions or [])
    only_entry_types, entry_types_problem = clean_entry_types(only_entry_types)
    if entry_types_problem:
        return [], [], entry_types_problem
    match_unit = _clean_match_unit(match_unit, match_type, whole_log)
    color_whole_line = _color_whole_line_for(color_whole_line, match_type, match_unit)
    patterns = _patterns_for(match_type, source_text, match_unit)
    script_error = _script_rule_error(match_type, source_text, user, whole_log)
    whole_log_error = _whole_log_error(whole_log, status, match_type)
    if not patterns:
        return [], [], 'Rule source text is required.'
    if status not in dict(ClassificationRule.CREATABLE_STATUS_CHOICES):
        return [], [], 'Invalid status.'
    if match_type not in dict(ClassificationRule.MATCH_TYPE_CHOICES):
        return [], [], 'Invalid match type.'
    if whole_log_error:
        return [], [], whole_log_error
    if script_error:
        return [], [], script_error
    conditions_problem = conditions_error(conditions, whole_log=whole_log) if conditions else None
    if conditions_problem:
        return [], [], conditions_problem

    priority = _coerce_priority(raw_priority, match_type)
    condition_key = condition_key_for(conditions)
    existing = set(
        ClassificationRule.objects.filter(
            owner=user,
            status=status,
            match_type=match_type,
            whole_log=whole_log,
            condition_key=condition_key,
            match_unit=match_unit,
            source_text__in=patterns,
        ).values_list('source_text', flat=True)
    )

    to_create = []
    skipped = []
    for pattern in patterns:
        if pattern in existing:
            skipped.append(pattern)
            continue
        parsed = parse_rule_line(pattern, status=status, source_name=source_name, match_unit=match_unit)
        if parsed and match_type in (ClassificationRule.MATCH_PARSED_ENTRY, ClassificationRule.MATCH_FILEPATH):
            parsed['match_type'] = match_type
        entry_type = (parsed or {}).get('entry_type', '') if match_type == ClassificationRule.MATCH_PARSED_ENTRY else ''
        scope = log_scope
        if scope is not None and log_scope_default:
            # The picker's "default": a Spor parsed rule's own default.
            scope = _spor_default_scope(scope, entry_type)
        all_log_types, log_types = scope or default_rule_scope(match_type, entry_type=entry_type)
        create_kwargs = {
            'owner': user,
            'status': status,
            'match_type': match_type,
            'source_text': pattern,
            'description': description,
            'priority': priority,
            'whole_log': whole_log,
            'color_whole_line': color_whole_line,
            'color_match': _color_match_for(color_match, status),
            'match_unit': match_unit,
            'only_entry_types': [] if whole_log else list(only_entry_types),
            'all_log_types': all_log_types,
            'log_types': list(log_types),
            'condition_key': condition_key,
        }
        if parsed:
            for field in (*REPARSE_FIELDS, 'source_name'):
                if parsed.get(field):
                    create_kwargs[field] = parsed[field]
        to_create.append(ClassificationRule(**create_kwargs))

    if not to_create:
        return [], skipped, None
    # One transaction: a rule with a condition_key must never be left without
    # its RuleCondition rows (e.g. a fact deleted meanwhile).
    with transaction.atomic():
        created = ClassificationRule.objects.bulk_create(to_create)
        if conditions:
            RuleCondition.objects.bulk_create([
                RuleCondition(
                    rule=rule, fact_id=spec.fact_id, tag_id=spec.tag_id, polarity=spec.polarity, scope=spec.scope,
                )
                for rule in created for spec in conditions
            ])
    # bulk_create sends no signals, so auto tags are added here.
    auto_tag_rules(created)
    # The picker already shows the auto tags filled in, so with a
    # picker its tags are the rules' tags - a removed auto tag stays off.
    if tag_ids is not None:
        _set_rule_tags(created, tag_ids)
    invalidate_for_rule_owner(user)
    return created, skipped, None


def _kept_log_scope_params(log_scope, match_type) -> dict:
    """Query params that carry a log type scope over to the next add page, or
    {} when it is just the match type's default. The picker always posts its
    value; carried over, the next page would take it as the user's own choice
    and stop following the match type (file path rules: all log types)."""
    if log_scope is None:
        return {}
    all_log_types, log_types = log_scope
    default_all, default_types = default_rule_scope(match_type)
    if all_log_types == default_all and (all_log_types or sorted(log_types) == sorted(default_types)):
        return {}
    return {
        'log_scope': ALL_LOG_TYPES if all_log_types else 'selected',
        'log_types': list(log_types),
    }


def _report_created_rules(request, created, skipped, noun='rule') -> bool:
    """Flash the outcome of `create_rules` (or create_fact_rules, `noun` "fact
    rule"); return True when any rule was created."""
    m = len(skipped)
    skipped_text = f'{m} duplicate{"" if m == 1 else "s"} skipped: {_format_skipped(skipped)}' if m else ''
    if not created:
        messages.error(request, f'No {noun}s created. {skipped_text}')
        return False
    n = len(created)
    messages.success(request, f'{n} {noun}{"" if n == 1 else "s"} created.')
    if skipped_text:
        messages.warning(request, skipped_text)
    return True


@login_required
@require_http_methods(["GET", "POST"])
def add_rule_view(request):
    """Dedicated page for adding a new classification rule with log preview."""
    form_status = request.GET.get('status', '').strip()
    form_match_type = request.GET.get('match_type', '').strip()
    form_source_text = ''
    form_description = ''
    form_priority = ''
    form_whole_log = request.GET.get('whole_log') == '1'
    form_color_whole_line = request.GET.get('color_whole_line') == '1'
    form_color_match = request.GET.get('color_match') != '0'
    form_match_unit = (
        ClassificationRule.MATCH_UNIT_BLOCK if request.GET.get('match_unit') == ClassificationRule.MATCH_UNIT_BLOCK
        else ClassificationRule.MATCH_UNIT_LINE
    )
    # Advanced: only lines parsed as these types (spor_extractors.ALL_ENTRY_TYPES).
    form_only_entry_types = []
    # None: the post had no tag picker, so auto-apply alone decides the tags.
    form_tag_ids = None
    # Advanced: the conditions of the new rules (fact_service.ConditionSpec list).
    form_conditions = None
    # None: the match type's default scope. Kept across "create" via the query string.
    form_log_scope = _log_scope_from_query(request.GET)
    log_scope_error = None

    if form_status not in dict(ClassificationRule.CREATABLE_STATUS_CHOICES):
        form_status = ClassificationRule.STATUS_MALWARE
    if form_match_type not in dict(ClassificationRule.MATCH_TYPE_CHOICES):
        form_match_type = ClassificationRule.MATCH_EXACT

    # Advanced option: record a fact instead of setting a status (views.facts).
    fact_fields = {
        'record_fact': request.GET.get('record_fact') == '1',
        'fact_id': request.GET.get('fact', '').strip(),
        'new_fact_name': '',
    }
    if request.method == 'POST':
        from .facts import create_fact_rules, fact_form_fields, fact_rule_add_redirect

        fact_fields = fact_form_fields(request)

    if request.method == 'POST' and fact_fields['record_fact']:
        match_type = request.POST.get('match_type', '').strip()
        source_text = request.POST.get('source_text', '').strip()
        description = request.POST.get('description', '').strip()
        whole_log = request.POST.get('whole_log') == 'on'
        form_status = request.POST.get('status', '').strip() or form_status
        form_match_type = match_type
        form_source_text = source_text
        form_description = description
        form_priority = request.POST.get('priority', '').strip()
        form_whole_log = whole_log
        form_log_scope, log_scope_error = _log_scope_from_post(request)
        posted_types, entry_types_problem = entry_types_from_post(request)
        form_only_entry_types = posted_types or []
        if log_scope_error or entry_types_problem:
            messages.error(request, log_scope_error or entry_types_problem)
        else:
            fact, created, skipped, error = create_fact_rules(
                request.user,
                fact_id=fact_fields['fact_id'],
                new_fact_name=fact_fields['new_fact_name'],
                match_type=match_type,
                source_text=source_text,
                description=description,
                whole_log=whole_log,
                source_name=f'web-add-rule:{request.user.username}',
                log_scope=form_log_scope,
                only_entry_types=form_only_entry_types,
            )
            if error:
                messages.error(request, error)
            elif _report_created_rules(request, created, skipped, noun='fact rule'):
                return fact_rule_add_redirect(fact, match_type, whole_log, form_log_scope)
            if fact is not None:
                # A new fact was created or reused: offer it as the selection.
                fact_fields = {**fact_fields, 'fact_id': str(fact.pk), 'new_fact_name': ''}
    elif request.method == 'POST':
        status = request.POST.get('status', '').strip()
        match_type = request.POST.get('match_type', '').strip()
        source_text = request.POST.get('source_text', '').strip()
        description = request.POST.get('description', '').strip()
        whole_log = request.POST.get('whole_log') == 'on'
        form_match_unit = _clean_match_unit(_match_unit_from_post(request), match_type, whole_log)
        color_whole_line = _color_whole_line_for(
            request.POST.get('color_whole_line') == 'on', match_type, form_match_unit
        )
        raw_priority = request.POST.get('priority', '').strip()
        form_status = status
        form_match_type = match_type
        form_source_text = source_text
        form_description = description
        form_priority = raw_priority
        form_whole_log = whole_log
        form_color_whole_line = color_whole_line
        form_color_match = _color_match_for(_color_match_from_post(request), status)
        form_tag_ids = _tag_ids_from_post(request)
        form_log_scope, log_scope_error = _log_scope_from_post(request)
        form_conditions, conditions_problem = _conditions_from_post(request)
        posted_types, entry_types_problem = entry_types_from_post(request)
        form_only_entry_types = posted_types or []
        if log_scope_error or conditions_problem or entry_types_problem:
            created, skipped, error = [], [], log_scope_error or conditions_problem or entry_types_problem
        else:
            created, skipped, error = create_rules(
                request.user,
                status=status,
                match_type=match_type,
                source_text=source_text,
                description=description,
                raw_priority=raw_priority,
                whole_log=whole_log,
                color_whole_line=color_whole_line,
                color_match=form_color_match,
                tag_ids=form_tag_ids,
                source_name=f'web-add-rule:{request.user.username}',
                log_scope=form_log_scope,
                conditions=form_conditions,
                match_unit=form_match_unit,
                only_entry_types=form_only_entry_types,
                log_scope_default=_log_scope_is_default(request),
            )
        if error:
            messages.error(request, error)
        elif _report_created_rules(request, created, skipped):
            keep_params = {'status': status, 'match_type': match_type}
            if whole_log:
                keep_params['whole_log'] = '1'
            if color_whole_line:
                keep_params['color_whole_line'] = '1'
            if not form_color_match:
                keep_params['color_match'] = '0'
            if form_match_unit == ClassificationRule.MATCH_UNIT_BLOCK:
                keep_params['match_unit'] = form_match_unit
            keep_params.update(_kept_log_scope_params(form_log_scope, match_type))
            return redirect(f"{reverse('add_rule')}?{urlencode(keep_params, doseq=True)}")

    form = {
        'status': form_status,
        'match_type': form_match_type,
        'source_text': form_source_text,
        'description': form_description,
        'priority': form_priority,
        'whole_log': form_whole_log,
        'color_whole_line': form_color_whole_line,
        'color_match': form_color_match,
        'match_unit': form_match_unit,
        'only_entry_types': form_only_entry_types,
        # New rules are always created enabled; the add form has no such field.
        'is_enabled': True,
        'tag_ids': form_tag_ids or [],
        'log_scope': form_log_scope,
        'log_scope_error': log_scope_error,
        'conditions': form_conditions,
        **fact_fields,
    }
    return render(
        request, 'add_rule.html', _rule_form_context(request.user, form, editing=False)
    )


@login_required
@require_http_methods(["GET", "POST"])
def edit_rule_view(request, pk: int):
    """Full-page editor for one rule: the add-rule form plus its live line preview.

    Shares `add_rule.html` with `add_rule_view` (the same way `edit_log_type_rule_view`
    shares its template) and saves through `_apply_rule_edit`, as the token API does.
    """
    rule = _rule_for_editor_or_404(request, pk)

    if request.method == 'POST':
        return_q = request.POST.get('return_q', '')
        form = _rule_form_from_post(request)
        # A POST without the picker keeps the rule's own scope, both when
        # saving and when shown here.
        if form['log_scope'] is None and not form['log_scope_error']:
            form['log_scope'] = (rule.all_log_types, list(rule.log_types or []))
        error = _apply_rule_edit(rule, form, request.user)
        if error:
            messages.error(request, error)
        else:
            messages.success(request, 'Rule updated.')
            return redirect_with_return_q('rules', return_q)
    else:
        return_q = request.GET.get('return_q', '')
        form = _rule_form_from_rule(rule)

    _warn_about_unassignable_values(request, rule)
    return render(request, 'add_rule.html', _rule_form_context(
        request.user, form,
        editing=True, return_q=sanitize_return_q(return_q), rule=rule,
    ))


CASE_INSENSITIVE_FLAG = '(?i)'


def _regex_pattern_warnings(patterns) -> list[dict]:
    """Warnings for valid but suspect regex patterns, one entry per pattern that
    has any: rejected by re2 (fallback), slow on adversarial input (slow), or
    starting with the (?i) flag, which makes regex matching slow
    (case_insensitive)."""
    regex_warnings = []
    for pattern in patterns:
        evaluation = evaluate_regex_pattern(pattern)
        warning_kinds = []
        if not evaluation['re2_ok']:
            warning_kinds.append('fallback')
        if evaluation['is_slow']:
            warning_kinds.append('slow')
        if pattern.lstrip().startswith(CASE_INSENSITIVE_FLAG):
            warning_kinds.append('case_insensitive')
        if not warning_kinds:
            continue
        regex_warnings.append({
            'pattern': pattern,
            'kinds': warning_kinds,
            're2_error': evaluation['re2_error'],
            'worst_ms': round(evaluation['worst_ms'], 2),
            'worst_input': evaluation['worst_input'],
        })
    return regex_warnings


def _is_spor_parsed_rule(rule) -> bool:
    """Every pattern of a rule test payload is a Spor parsed rule."""
    if rule['match_type'] != ClassificationRule.MATCH_PARSED_ENTRY or rule['whole_log']:
        return False
    for pattern in rule['patterns']:
        parsed = parse_rule_line(pattern, status=rule['status'], match_unit=rule['match_unit'])
        if not parsed or not (parsed.get('entry_type') or '').startswith('spor_'):
            return False
    return True


def _single_scope_log_type(raw_scope):
    """The log type of a rule scope naming exactly one type (e.g. Spor), else None."""
    if not isinstance(raw_scope, list):
        return None
    scope, error = normalize_log_type_selection(raw_scope)
    if error or scope[0] or len(scope[1]) != 1:
        return None
    return scope[1][0]


def _read_rule_test_payload(request):
    """Parse and validate the rule definition the two rule preview APIs share.

    Returns ``(payload, rule, error_response)``: the raw JSON payload, the cleaned
    rule fields with the source split into ``patterns``, and an error response
    that is set (and the other two None) when the request must be refused.
    """
    payload, error = PayloadValidator.json_object(request)
    if error:
        return None, None, error

    source_text = (payload.get('source_text') or '').strip()
    status = (payload.get('status') or '?').strip()
    match_type = (payload.get('match_type') or '').strip()
    raw_priority = payload.get('priority')
    whole_log = bool(payload.get('whole_log'))
    description = payload.get('description')
    match_unit = _clean_match_unit(payload.get('match_unit'), match_type, whole_log)

    def refuse(message, status_code=400):
        return None, None, JsonResponse({'error': message}, status=status_code)

    if not source_text:
        return refuse('Field "source_text" is required.')
    if status not in VALID_STATUSES:
        status = '?'

    # Previewing a script rule executes the submitted snippet, so it is gated to
    # moderators exactly like authoring one.
    if match_type == ClassificationRule.MATCH_SCRIPT and not is_moderator(request.user):
        return refuse('Script rules can only be tested by moderators.', 403)

    if raw_priority is None or raw_priority == '':
        priority = None
    else:
        try:
            priority = max(PRIORITY_MIN, min(PRIORITY_MAX, int(raw_priority)))
        except (TypeError, ValueError):
            priority = None

    patterns = _patterns_for(match_type, source_text, match_unit)
    if not patterns:
        return refuse('Field "source_text" is required.')
    if len(patterns) > 100:
        return refuse('At most 100 patterns are allowed.')
    if whole_log and match_type not in (ClassificationRule.MATCH_REGEX, ClassificationRule.MATCH_SCRIPT):
        return refuse('Whole-log rules support only regex and script match types.')
    only_entry_types, entry_types_problem = clean_entry_types(payload.get('only_entry_types'))
    if entry_types_problem:
        return refuse(entry_types_problem)
    conditions = []
    if payload.get('conditions'):
        conditions, conditions_problem = conditions_from_payload(payload.get('conditions'))
        conditions_problem = conditions_problem or conditions_error(conditions, whole_log=whole_log)
        if conditions_problem:
            return refuse(conditions_problem)

    return payload, {
        'patterns': patterns,
        'status': status,
        'match_type': match_type,
        'priority': priority,
        'whole_log': whole_log,
        'match_unit': match_unit,
        'only_entry_types': [] if whole_log else only_entry_types,
        'conditions': conditions,
        # Shown filled in with the matched data, for alert rules.
        'description': description.strip() if isinstance(description, str) else '',
        # Single-type scope: the type the preview's pasted text is laid out as.
        'scope_log_type': _single_scope_log_type(payload.get('log_types')),
        # The rule editor passes the rule it is editing so the preview reports the
        # lines as they would look without it -- otherwise the saved copy shows up
        # as an existing match and can appear to shadow the user's own pending
        # edit. Honoured only for a rule the caller owns.
        'exclude_rule_id': _owned_rule_id(payload.get('exclude_rule_id'), request.user),
    }, None


@login_required
@require_http_methods(["POST"])
def test_rule_api(request):
    """Test a rule definition against a list of log lines and return per-line match results."""
    payload, rule, error_response = _read_rule_test_payload(request)
    if error_response:
        return error_response

    lines = payload.get('lines', [])
    if not isinstance(lines, list) or len(lines) > 500:
        return JsonResponse({'error': 'Field "lines" must be a list with at most 500 entries.'}, status=400)
    result, error = pasted_rule_test(payload, rule, lines, request.user)
    if error:
        return JsonResponse({'error': error}, status=400)
    return JsonResponse(result)


def pasted_rule_test(payload, rule, lines, user):
    """``(result, error)`` of a candidate rule (``_read_rule_test_payload``) on
    pasted ``lines``, read as one small log, as the add-rule page tests them;
    ``user``'s rule set gives the existing verdicts. A whole-log rule gives
    one log-level result. ``error`` is a message for an HTTP 400."""
    patterns = rule['patterns']
    status = rule['status']
    match_type = rule['match_type']

    # Whole-log rules run once against the entire log (regex / script only), so the
    # preview reconstructs the pasted text and returns a single log-level verdict.
    # The pasted text as one small log: the conditions of the rule are checked
    # against the facts found in it (the editor sends it as `log_text`).
    pasted = payload.get('log_text')
    if not isinstance(pasted, str):
        pasted = '\n'.join(str(line) for line in lines)
    preview_log_type = rule['scope_log_type'] or detect_log_type(pasted)
    if (
        rule_scope_log_type(preview_log_type) is None
        and rule['match_unit'] == ClassificationRule.MATCH_UNIT_BLOCK
        and spor_extractors.parse_block(patterns[0].split('\n')) is not None
    ):
        # Pasted Spor lines without the log's header: laid out as Spor.
        preview_log_type = LOG_TYPE_SPOR
    fact_buckets = None
    if rule['conditions']:
        fact_buckets = _get_cached_rule_buckets(resolve_user_rule_set_key(user), preview_log_type)

    if rule['whole_log']:
        log_text = '\n'.join(str(line) for line in lines)
        try:
            result_payload = build_wholelog_rule_test_result(
                patterns, match_type, log_text, alert_description=_alert_description(rule),
            )
        except ValueError as exc:
            return None, str(exc)
        if rule['conditions'] and result_payload.get('matched'):
            holds, explanation = wholelog_condition_report(
                pasted, rule['conditions'], fact_buckets, preview_log_type, rule['exclude_rule_id'],
            )
            result_payload['condition_note'] = (
                f'conditions hold: {explanation}' if holds else f'not applied: {explanation}'
            )
            if not holds:
                result_payload['matched'] = False
        if match_type == ClassificationRule.MATCH_REGEX:
            regex_warnings = _regex_pattern_warnings(patterns)
            if regex_warnings:
                result_payload['regex_warnings'] = regex_warnings
        _add_placeholder_warning(result_payload, rule)
        return result_payload, None

    condition_check = None
    if rule['conditions']:
        condition_check = pasted_condition_check(
            pasted, len(lines), rule['conditions'], fact_buckets, preview_log_type, rule['exclude_rule_id'],
        )
    try:
        response_payload = build_rule_test_results(
            patterns=patterns,
            status=status,
            match_type=match_type,
            lines=lines,
            priority=rule['priority'],
            exclude_rule_id=rule['exclude_rule_id'],
            rule_set_key=resolve_user_rule_set_key(user),
            only_entry_types=rule['only_entry_types'],
            condition_check=condition_check,
            match_unit=rule['match_unit'],
            log_type=preview_log_type,
            alert_description=_alert_description(rule),
        )
    except ValueError as exc:
        return None, str(exc)

    if match_type == ClassificationRule.MATCH_REGEX:
        # Invalid patterns are already rejected with HTTP 400 by
        # build_rule_test_results, so by the time we get here every pattern
        # compiles in stdlib re.
        regex_warnings = _regex_pattern_warnings(patterns)
        if regex_warnings:
            response_payload['regex_warnings'] = regex_warnings
    _add_placeholder_warning(response_payload, rule)

    return response_payload, None


def _alert_description(rule):
    """The description a tested alert rule's text is filled from; '' otherwise."""
    return rule['description'] if rule['status'] == ClassificationRule.STATUS_ALERT else ''


def _add_placeholder_warning(result, rule):
    """Say in a rule test result which placeholders the rule can never fill."""
    warning = alert_text.placeholder_warning(
        rule['status'], rule['description'], rule['match_type'], rule['patterns'],
    )
    if warning:
        result['placeholder_warning'] = warning


# The stored-log preview reruns on every edit in the rule editor, so each request
# is bounded three ways: how many logs it reads, how many distinct matched lines
# it returns, and wall-clock time.
LOG_PREVIEW_MAX_LOGS = 50
LOG_PREVIEW_MAX_LINES = 200
LOG_PREVIEW_TIME_BUDGET_S = 3.0
# Only complete scans: FRST and Addition merged into one log.
LOG_PREVIEW_LOG_TYPE = 'FRST&Addition'


def _log_preview_log_types(raw_scope):
    """The log types whose newest uploads the stored-log preview scans: exactly
    the rule's types, or ALL_LOG_TYPES (no type filter) for "all log types".
    A request without a valid scope scans FRST&Addition logs, as it always has.
    """
    if raw_scope is None:
        return [LOG_PREVIEW_LOG_TYPE]
    scope, error = normalize_log_type_selection(raw_scope)
    if error:
        return [LOG_PREVIEW_LOG_TYPE]
    return ALL_LOG_TYPES if scope[0] else list(scope[1])


def _first_log_types(matches, log_type_by_upload) -> list:
    """The log type of the first log each scanned line was found in (None if unknown)."""
    return [
        log_type_by_upload.get(entry['logs'][0]['upload_id']) if entry.get('logs') else None
        for entry in matches
    ]


def _log_preview_scope_text(log_types) -> str:
    """The editor's wording for what _log_preview_log_types scans."""
    if log_types == ALL_LOG_TYPES:
        return 'newest uploaded logs of every type'
    return f"newest uploaded {', '.join(log_types)} logs"


@deny_guests
@login_required
@require_http_methods(["POST"])
def test_rule_logs_api(request):
    """Test a rule definition against the newest stored logs.

    Scans the logs of the rule's log types (see _log_preview_log_types) the
    user can open in the analyzer (own and
    general channel, not trashed) and returns the distinct lines the rule matches, each with the
    same per-line verdict `test_rule_api` gives plus the logs it occurs in. A
    whole-log alert rule instead returns the logs it would fire on.
    """
    payload, rule, error_response = _read_rule_test_payload(request)
    if error_response:
        return error_response

    patterns = rule['patterns']
    match_type = rule['match_type']
    log_types = _log_preview_log_types(payload.get('log_types'))
    if _is_spor_parsed_rule(rule):
        # A Spor parsed rule only ever matches Spor logs, whatever the picker says.
        log_types = [LOG_TYPE_SPOR]

    if match_type == ClassificationRule.MATCH_REGEX:
        # The paste preview only warns about slow patterns; run over dozens of
        # whole logs one could stall the worker, so it is refused here.
        for pattern in patterns:
            evaluation = evaluate_regex_pattern(pattern)
            if evaluation['stdlib_ok'] and evaluation['is_slow']:
                return JsonResponse({
                    'error': 'This regex is too slow to run against stored logs '
                             f"({evaluation['worst_ms']:.0f} ms on a {evaluation['worst_input']} input).",
                }, status=400)

    logs = get_action_scoped_uploads(request.user).live()
    if log_types != ALL_LOG_TYPES:
        logs = logs.filter(log_type__in=log_types)
    rows = (
        logs
        .order_by('-created_at')
        .values_list('pk', 'upload_id', 'content', 'log_type', 'content_hash')[:LOG_PREVIEW_MAX_LOGS]
        .iterator(chunk_size=10)
    )
    # Each matched line's existing verdict uses the rules of its log's type.
    log_type_by_upload = {}
    # A rule with conditions: checked against the facts of each log's cached
    # analysis (the viewer's rule set), or found from the log's content where
    # that is out of date; logs the time budget leaves no time for are unchecked.
    fact_check = CachedFactCheck(
        rule['conditions'], resolve_user_rule_set_key(request.user), rule['exclude_rule_id'], read_content=True,
    ) if rule['conditions'] else None
    if fact_check is not None:
        # Before the clock starts: what finds the facts in a log's content.
        fact_check.warm(logs.order_by('-created_at').values_list('log_type', flat=True)[:LOG_PREVIEW_MAX_LOGS])
    deadline = time.monotonic() + LOG_PREVIEW_TIME_BUDGET_S
    if fact_check is not None:
        fact_check.deadline = deadline

    def corpus():
        for upload_pk, upload_id, content, log_type, content_hash in rows:
            log_type_by_upload[upload_id] = log_type
            if fact_check is not None:
                fact_check.prepare(upload_pk, upload_id, content, content_hash, log_type)
            yield upload_id, content

    logs = corpus()

    try:
        if rule['whole_log']:
            response_payload = scan_logs_for_wholelog_matches(
                patterns, match_type, logs, deadline=deadline, line_check=fact_check,
                alert_description=_alert_description(rule),
            )
        else:
            scan = scan_logs_for_rule_matches(
                patterns, rule['status'], match_type, logs,
                max_lines=LOG_PREVIEW_MAX_LINES, deadline=deadline,
                only_entry_types=rule['only_entry_types'],
                line_check=fact_check,
                match_unit=rule['match_unit'],
                log_type_for=log_type_by_upload.get,
            )
            matches = scan.pop('matches')
            response_payload = build_rule_test_results(
                patterns=patterns,
                status=rule['status'],
                match_type=match_type,
                lines=[entry['line'] for entry in matches],
                priority=rule['priority'],
                exclude_rule_id=rule['exclude_rule_id'],
                rule_set_key=resolve_user_rule_set_key(request.user),
                line_log_types=_first_log_types(matches, log_type_by_upload),
                line_inputs=[entry.get('line_inputs') for entry in matches],
                alert_description=_alert_description(rule),
                only_entry_types=rule['only_entry_types'],
                match_unit=rule['match_unit'],
                blocks=rule['match_unit'] == ClassificationRule.MATCH_UNIT_BLOCK,
            )
            for result, entry in zip(response_payload['results'], matches):
                result['logs'] = entry['logs']
                result['log_count'] = entry['log_count']
            response_payload.update(scan)
    except ValueError as exc:
        return JsonResponse({'error': str(exc)}, status=400)
    if fact_check is not None:
        fact_check.save()

    _add_placeholder_warning(response_payload, rule)
    response_payload['max_logs'] = LOG_PREVIEW_MAX_LOGS
    response_payload['max_lines'] = LOG_PREVIEW_MAX_LINES
    response_payload['log_types'] = log_types
    return JsonResponse(response_payload)
