"""
Full-text search across uploaded log contents.

Reached from the profile menu rather than the main nav: looking up an indicator
across every stored log is an occasional task, not part of the daily uploads
workflow. Searches all non-trashed logs regardless of channel, mirroring the
existing detail/diff/download views which are also unscoped; a restricted
helper searches only their own logs (rule_sets.visible_uploads).
"""

import hashlib
import re

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.cache import cache
from django.core.paginator import Paginator
from django.db.models.functions import Lower
from django.http import HttpResponse
from django.shortcuts import redirect, render
from django.urls import reverse
from django.views.decorators.http import require_http_methods
from urllib.parse import urlencode

from .. import regex_engine
from ..analyzer import evaluate_regex_pattern
from ..fact_service import facts_found_by_upload, logs_with_facts, parse_fact_ids, unanalyzed_filter
from ..models import ClassificationRule, Fact, UploadedLog
from ..rule_sets import (
    SHARED_RULE_SET_KEY, home_rule_set_key, is_restricted_key, is_rule_restricted, resolve_viewer_rule_set_key,
    split_viewer_key, visible_uploads,
)
from ..rule_usage import first_decided_line, logs_deciding_rules
from ..tagging import (
    _fresh_analyses, first_tagged_line, found_tags_by_upload, logs_with_tags, parse_ids, parse_tag_ids,
    selected_tags_for_picker,
)
from ..upload_utils import get_fresh_cached_analysis
from .guest import deny_guests
from .utils import build_uploaded_logs_zip

# Regex mode scans log bodies in Python, so the result set is capped to keep a
# single request bounded. Substring mode is capped the same way for consistent
# pagination and an honest "showing the first N" notice.
SEARCH_MATCH_LIMIT = 500
ZIP_MATCH_LIMIT = 100
RESULTS_PER_PAGE = 10
# Paging re-runs the search, which in regex mode means rescanning every log body.
# The matched ids are cached briefly so page 2 is a lookup rather than a rescan;
# the trade-off is that logs uploaded within the window are missed by a repeated
# identical search.
SEARCH_CACHE_TIMEOUT = 300
PREVIEW_MAX_CHARS = 300
PREVIEW_LEAD_CHARS = 60
PREVIEW_HIT_MAX_CHARS = 200


def _build_matcher(query, use_regex, case_sensitive=False):
    """Return ``(matcher, error)`` where matcher(line) -> (start, end) or None.

    Matching is case-insensitive unless `case_sensitive` is set. Regex patterns are
    validated with the analyzer's shared evaluator so that only linear-time
    (re2-compatible) patterns reach the scan; constructs re2 rejects — lookaround,
    backreferences — would fall back to stdlib re and expose the scan to
    catastrophic backtracking.
    """
    if not use_regex:
        if case_sensitive:
            def match_substring(line):
                index = line.find(query)
                return (index, index + len(query)) if index >= 0 else None
        else:
            needle = query.lower()

            def match_substring(line):
                index = line.lower().find(needle)
                return (index, index + len(needle)) if index >= 0 else None

        return match_substring, None

    evaluation = evaluate_regex_pattern(query)
    if not evaluation['stdlib_ok']:
        return None, f"invalid regex: {evaluation['stdlib_error']}"

    if regex_engine.RE2_AVAILABLE:
        if not evaluation['re2_ok']:
            return None, (
                'this regex uses constructs the fast engine does not support '
                '(lookahead, lookbehind or backreferences). rewrite it without them, '
                f"or use substring search. details: {evaluation['re2_error']}"
            )
        compiled = regex_engine.compile(query, ignore_case=not case_sensitive, fallback=False)
    else:
        # No re2 binding: stdlib re is the only option, so refuse patterns that
        # benchmark slow on adversarial input rather than risk stalling a worker.
        if evaluation['is_slow']:
            return None, (
                'this regex is too slow to run against every log '
                f"({evaluation['worst_ms']:.0f} ms on a {evaluation['worst_input']} input). "
                'simplify it or use substring search.'
            )
        compiled = re.compile(query, 0 if case_sensitive else re.IGNORECASE)

    def match_regex(line):
        found = compiled.search(line)
        return (found.start(), found.end()) if found else None

    return match_regex, None


def _clip_preview(line, start, end):
    """Split a matched line into ``(before, hit, after)`` clipped for display.

    Returned separately so the template can escape each piece and highlight only
    the hit — user content is never marked safe.
    """
    hit = line[start:end]
    if len(hit) > PREVIEW_HIT_MAX_CHARS:
        hit = hit[:PREVIEW_HIT_MAX_CHARS] + '…'

    before = line[:start]
    after = line[end:]

    if len(before) + len(hit) + len(after) > PREVIEW_MAX_CHARS:
        if len(before) > PREVIEW_LEAD_CHARS:
            before = '…' + before[-PREVIEW_LEAD_CHARS:]
        remaining = max(0, PREVIEW_MAX_CHARS - len(before) - len(hit))
        if len(after) > remaining:
            after = after[:remaining] + '…'

    return before, hit, after


def _first_hit(content, matcher):
    """Return the first matching line as ``(line_number, before, hit, after)``."""
    for line_number, raw_line in enumerate(content.splitlines(), start=1):
        line = raw_line.rstrip('\r')
        span = matcher(line)
        if span is None:
            continue
        before, hit, after = _clip_preview(line, span[0], span[1])
        return line_number, before, hit, after
    return None


def _base_queryset(user=None):
    """The logs a search by `user` looks in (rule_sets.visible_uploads); None: all live logs."""
    return visible_uploads(user, UploadedLog.objects.live())


def _search_cache_key(
    query, use_regex, case_sensitive, log_type, limit, tag_ids=(), rule_set_key='', fact_ids=(), rule_ids=(),
    user=None,
):
    """Cache key for one search. Hashed because queries are arbitrary user text.
    A restricted helper's searches (over their own logs only) get keys of their own."""
    tags, facts, rules = (','.join(str(pk) for pk in sorted(ids)) for ids in (tag_ids, fact_ids, rule_ids))
    viewer = f'own:{user.pk}' if is_rule_restricted(user) else ''
    digest = hashlib.md5(
        f'{int(use_regex)}|{int(case_sensitive)}|{limit}|{log_type}|{tags}|{facts}|{rules}|{rule_set_key}|{viewer}|'
        f'{query}'.encode('utf-8')
    ).hexdigest()
    return f'log-search-ids:{digest}'


def search_matching_log_ids(
    query, use_regex, limit, case_sensitive=False, log_type='',
    tag_ids=(), rule_set_key=SHARED_RULE_SET_KEY, fact_ids=(), rule_ids=(), user=None,
):
    """Find logs `user` may see (rule_sets.visible_uploads; None: all) whose
    content matches `query`, that contain every tag in
    `tag_ids` and every fact in `fact_ids`, and that every rule in `rule_ids` decides.

    Returns ``(log_ids, truncated, error, matcher, tag_unanalyzed_count)``.
    `log_ids` preserves the model's newest-first ordering and holds at most
    `limit` entries; `truncated` is True when more logs matched than the limit
    allows. The compiled `matcher` is handed back so callers can build previews
    without re-validating the pattern (regex validation benchmarks the pattern
    and is not free); it is None for a search by tags or facts only.

    An optional `log_type` narrows the search to one kind of log, which also
    shrinks the regex scan. Tags are looked up in the cached analyses under
    `rule_set_key` (see tagging.logs_with_tags) before any content is scanned,
    and `tag_unanalyzed_count` says how many logs had no analysis to look in.
    Facts are looked up the same way, in the facts stored with those analyses
    (see fact_service.logs_with_facts). Rules are looked up in the hits stored
    with the analyses of each rule's own rule set (rule_usage.logs_deciding_rules),
    so a rule's logs are the ones its count on the rules page says.
    """
    if not query and not tag_ids and not fact_ids and not rule_ids:
        return [], False, None, None, 0

    matcher = None
    if query:
        matcher, error = _build_matcher(query, use_regex, case_sensitive)
        if error:
            return [], False, error, None, 0

    cache_key = _search_cache_key(
        query, use_regex, case_sensitive, log_type, limit, tag_ids, rule_set_key, fact_ids, rule_ids, user,
    )
    cached = cache.get(cache_key)
    if cached is not None:
        cached_ids, cached_truncated, cached_unanalyzed = cached
        return cached_ids, cached_truncated, None, matcher, cached_unanalyzed

    scoped = _base_queryset(user)
    if log_type:
        scoped = scoped.filter(log_type=log_type)

    # Each step searches the logs the one before left, which all had an
    # analysis to read there, so the unanalyzed logs of the steps never overlap
    # and add up (the fact step reads the tag step's analyses: after it, none).
    tag_unanalyzed_count = 0
    narrowed_ids = None
    for ids, narrow in (
        (tag_ids, lambda logs: logs_with_tags(tag_ids, rule_set_key, logs)),
        (fact_ids, lambda logs: logs_with_facts(fact_ids, rule_set_key, logs)),
        (rule_ids, lambda logs: logs_deciding_rules(rule_ids, logs)),
    ):
        if ids:
            narrowed_ids, unanalyzed_count = narrow(scoped)
            scoped = scoped.filter(pk__in=narrowed_ids)
            tag_unanalyzed_count += unanalyzed_count

    if not query:
        log_ids = narrowed_ids[: limit + 1]
    elif not use_regex and not case_sensitive:
        # Case-insensitive substring matching pushes down to the database; fetch
        # one extra id so a truncated result set is distinguishable from an
        # exactly-full one.
        log_ids = list(
            scoped.filter(content__icontains=query).values_list('id', flat=True)[: limit + 1]
        )
    else:
        # Everything else is verified in Python. Regex cannot be pushed down
        # safely (SQLite and PostgreSQL disagree on syntax, and SQLite would run
        # the pattern through stdlib re), and `contains` is not case-sensitive on
        # SQLite, so neither can be trusted to the database. Substring searches
        # still narrow the scan with a case-insensitive prefilter — every
        # case-sensitive hit is also a case-insensitive one. iterator() keeps
        # memory bounded either way.
        candidates = scoped
        if not use_regex:
            candidates = candidates.filter(content__icontains=query)

        log_ids = []
        rows = candidates.values_list('id', 'content').iterator(chunk_size=25)
        for log_id, content in rows:
            if _first_hit(content, matcher) is not None:
                log_ids.append(log_id)
                if len(log_ids) > limit:
                    break

    truncated = len(log_ids) > limit
    log_ids = log_ids[:limit]
    cache.set(cache_key, (log_ids, truncated, tag_unanalyzed_count), SEARCH_CACHE_TIMEOUT)
    return log_ids, truncated, None, matcher, tag_unanalyzed_count


def _logs_in_id_order(log_ids, *, with_content=False, user=None):
    """Fetch logs for `log_ids`, preserving the given order.

    Re-applies the not-trashed filter so ids from a cached result set can never
    resurrect a log that has been deleted since the search ran, and keeps only
    logs `user` may see (None: all).
    """
    if not log_ids:
        return []
    logs = _base_queryset(user).filter(id__in=log_ids).select_related(
        'recipient_user', 'recipient_user__fenris_profile'
    )
    if not with_content:
        logs = logs.defer('content')
    by_id = {log.id: log for log in logs}
    return [by_id[log_id] for log_id in log_ids if log_id in by_id]


def _read_search_params(request):
    """Read the search term, its mode toggles, the log type filter and the
    tag, fact and rule filters."""
    log_type = request.GET.get('type', '').strip()
    if log_type not in available_log_types(request.user):
        log_type = ''
    return (
        request.GET.get('q', '').strip(),
        request.GET.get('regex') == '1',
        request.GET.get('case') == '1',
        log_type,
        parse_tag_ids(request.GET.getlist('tags')),
        parse_fact_ids(request.GET.getlist('facts')),
        _rule_filter_ids(request),
    )


def _rule_filter_ids(request):
    """The `rules` filter: ids of classification rules; a restricted helper
    keeps only their own, as they see no other owner's rules."""
    rules = ClassificationRule.objects.all()
    if is_rule_restricted(request.user):
        rules = rules.filter(owner=request.user)
    return parse_ids(request.GET.getlist('rules'), rules)


def _search_query_params(query, use_regex, case_sensitive, log_type, tag_ids=(), fact_ids=(), rule_ids=()):
    """Build the query-string params that carry a search across links."""
    params = {'q': query}
    if use_regex:
        params['regex'] = '1'
    if case_sensitive:
        params['case'] = '1'
    if log_type:
        params['type'] = log_type
    if tag_ids:
        params['tags'] = list(tag_ids)
    if fact_ids:
        params['facts'] = list(fact_ids)
    if rule_ids:
        params['rules'] = list(rule_ids)
    return params


def _searched_analysis(uploaded_log, rule_set_key):
    """The cached analysis a tag search reads for a log: the viewer's rule set's
    (with every status, as tagging._searched_rows), else the shared one."""
    rule_set_key, _off_statuses = split_viewer_key(rule_set_key)
    payload = get_fresh_cached_analysis(uploaded_log, rule_set_key)
    # Never the shared analysis for a helper training with their own rules.
    if payload is None and rule_set_key != SHARED_RULE_SET_KEY and not is_restricted_key(rule_set_key):
        payload = get_fresh_cached_analysis(uploaded_log, SHARED_RULE_SET_KEY)
    return payload


def _first_tagged_hit(uploaded_log, tag_ids, rule_set_key):
    """Preview of the first line carrying one of `tag_ids`, shaped like _first_hit.

    The line comes from the log's cached analysis, the same one the search
    read; its number is found in the content, since the analysis skips blank
    lines. None when only a whole-log rule or a warning carries the tag.
    """
    payload = _searched_analysis(uploaded_log, rule_set_key)
    _base_key, off_statuses = split_viewer_key(rule_set_key)
    return _line_preview(
        uploaded_log.content, first_tagged_line(payload, tag_ids, off_statuses) if payload else None,
    )


def _rule_payloads(upload_pks, rules):
    """``{upload pk: payload}`` the rule previews read: the analyses of the
    first rule's own rule set the search read (the same freshness test, so a
    listed log has its payload), for a page of logs in one query."""
    return dict(_fresh_analyses(
        UploadedLog.objects.filter(pk__in=upload_pks), home_rule_set_key(rules[0].owner),
    ).values_list('upload_id', 'payload'))


def _line_preview(content, analyzed_line):
    """Preview of the first log line whose text is `analyzed_line` (a line of
    an analysis payload, stripped), shaped like _first_hit. Its number is found
    in the content, since the analysis skips blank lines. None without a line."""
    if analyzed_line is None:
        return None
    for line_number, raw_line in enumerate((content or '').splitlines(), start=1):
        if raw_line.strip() == analyzed_line:
            before, hit, after = _clip_preview(raw_line.rstrip('\r'), 0, 0)
            return line_number, before, hit, after
    return None


def _first_fact_hit(content, found_facts, fact_ids):
    """Preview of the first log page line one of `fact_ids` was found on (from
    the log's stored facts, facts_found_by_upload), shaped like _first_hit.
    None when the facts are only about the whole log."""
    line_no = min((no for fact in found_facts if fact['id'] in fact_ids for no in fact['line_nos'] if no), default=None)
    lines = (content or '').split('\n')
    if line_no is None or line_no > len(lines):
        return None
    before, hit, after = _clip_preview(lines[line_no - 1].rstrip('\r'), 0, 0)
    return line_no, before, hit, after


def available_log_types(user=None):
    """Log types that actually occur among non-trashed logs `user` may see, for the filter dropdown."""
    return list(
        _base_queryset(user)
        .values_list('log_type', flat=True)
        .distinct()
        .order_by('log_type')
    )


@deny_guests
@login_required
@require_http_methods(["GET"])
def log_search_view(request):
    """Search the contents of every uploaded log and preview the first hit."""
    query, use_regex, case_sensitive, log_type, tag_ids, fact_ids, rule_ids = _read_search_params(request)
    rule_set_key = resolve_viewer_rule_set_key(request.user)

    log_ids, truncated, error, matcher, tag_unanalyzed_count = search_matching_log_ids(
        query, use_regex, SEARCH_MATCH_LIMIT, case_sensitive, log_type, tag_ids, rule_set_key, fact_ids, rule_ids,
        request.user,
    )
    rules_by_pk = ClassificationRule.objects.select_related('owner__fenris_profile').in_bulk(rule_ids)
    selected_rules = [rules_by_pk[pk] for pk in rule_ids if pk in rules_by_pk]

    page_obj = Paginator(log_ids, RESULTS_PER_PAGE).get_page(request.GET.get('page'))
    results = []
    if page_obj.object_list:
        page_logs = _logs_in_id_order(list(page_obj.object_list), with_content=True, user=request.user)
        page_pks = [log.pk for log in page_logs]
        tags_by_upload = found_tags_by_upload(page_pks, rule_set_key)
        # For the preview of a search by fact only; the cards list no facts.
        facts_by_upload = facts_found_by_upload(page_pks, rule_set_key) if fact_ids else {}
        rule_payloads = _rule_payloads(page_pks, selected_rules) if selected_rules and not matcher else {}
        for uploaded_log in page_logs:
            if matcher:
                hit = _first_hit(uploaded_log.content, matcher)
            elif selected_rules:
                # Preview of the first line one of the rules decided.
                hit = _line_preview(uploaded_log.content, first_decided_line(
                    rule_payloads.get(uploaded_log.pk), [rule.pk for rule in selected_rules],
                ))
            elif tag_ids:
                hit = _first_tagged_hit(uploaded_log, tag_ids, rule_set_key)
            else:
                hit = _first_fact_hit(uploaded_log.content, facts_by_upload.get(uploaded_log.pk, []), fact_ids)
            results.append({
                'log': uploaded_log,
                # Every tag found in the log, by name; none without a cached analysis.
                'tags': tags_by_upload.get(uploaded_log.pk, []),
                'line_number': hit[0] if hit else None,
                'before': hit[1] if hit else '',
                'hit': hit[2] if hit else '',
                'after': hit[3] if hit else '',
            })

    query_params = _search_query_params(query, use_regex, case_sensitive, log_type, tag_ids, fact_ids, rule_ids)
    fact_choices = list(Fact.objects.order_by(Lower('name')).values('pk', 'name'))
    by_pk = {fact['pk']: fact for fact in fact_choices}
    selected_facts = [by_pk[pk] for pk in fact_ids if pk in by_pk]

    return render(request, 'log_search.html', {
        'search_query': query,
        'use_regex': use_regex,
        'case_sensitive': case_sensitive,
        'log_type_filter': log_type,
        'log_types': available_log_types(request.user),
        'selected_tags': selected_tags_for_picker(tag_ids),
        'fact_choices': fact_choices,
        # The picker shows the first; more facts (from a link) ride along hidden.
        'selected_facts': selected_facts,
        'picked_fact_id': selected_facts[0]['pk'] if selected_facts else None,
        'selected_rules': selected_rules,
        'unanalyzed_filter': unanalyzed_filter(tag_ids, fact_ids, rule_ids),
        'tag_unanalyzed_count': tag_unanalyzed_count,
        'search_error': error,
        'results': results,
        'match_count': len(log_ids),
        'truncated': truncated,
        'over_zip_limit': len(log_ids) > ZIP_MATCH_LIMIT,
        'zip_limit': ZIP_MATCH_LIMIT,
        'search_limit': SEARCH_MATCH_LIMIT,
        'page_obj': page_obj,
        'pagination_query': urlencode(query_params, doseq=True),
        'download_query': urlencode(query_params, doseq=True),
    })


@deny_guests
@login_required
@require_http_methods(["GET"])
def log_search_download_view(request):
    """Download matching logs as a single zip archive.

    Without a selection this bundles the whole result set (capped); with
    `selected_upload_ids` it bundles exactly those logs, so the user can cherry-pick
    across result pages.
    """
    query, use_regex, case_sensitive, log_type, tag_ids, fact_ids, rule_ids = _read_search_params(request)
    selected_upload_ids = [
        value.strip() for value in request.GET.getlist('selected_upload_ids') if value.strip()
    ]

    error = None
    if selected_upload_ids:
        logs = list(
            _base_queryset(request.user)
            .filter(upload_id__in=selected_upload_ids[:ZIP_MATCH_LIMIT])
            .order_by('-created_at')
        )
    else:
        log_ids, _, error, _matcher, _unanalyzed = search_matching_log_ids(
            query, use_regex, ZIP_MATCH_LIMIT, case_sensitive, log_type,
            tag_ids, resolve_viewer_rule_set_key(request.user), fact_ids, rule_ids, request.user,
        )
        logs = _logs_in_id_order(log_ids, with_content=True, user=request.user) if log_ids else []

    if error or not logs:
        if error:
            fallback_message = error
        elif selected_upload_ids:
            fallback_message = 'None of the selected logs are available for download.'
        else:
            fallback_message = 'No logs matched this search.'
        messages.error(request, fallback_message)
        params = _search_query_params(query, use_regex, case_sensitive, log_type, tag_ids, fact_ids, rule_ids)
        return redirect(f"{reverse('log_search')}?{urlencode(params, doseq=True)}")

    response = HttpResponse(build_uploaded_logs_zip(logs), content_type='application/zip')
    response['Content-Disposition'] = 'attachment; filename="fenris_search_logs.zip"'
    return response
