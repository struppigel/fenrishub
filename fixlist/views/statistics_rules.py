"""The rules tab of the statistics page: what the shared rule set is made of.

Counts the enabled rules of the shared rule set (the one unassigned logs and
the stats snapshots are analyzed with; analyzer._rule_set_rules), so the total
matches the performance tab's "enabled rules". Private rule sets are left out.

Rules are deleted for good, so nothing here can say what the set held on a
past day: the growth charts count today's rules by when they were created. The
performance tab's rule count, recorded with every scan, is the true history.
"""

from django.db.models import Count, Min
from django.utils import timezone

from ..analyzer import _rule_set_rules
from ..models import ClassificationRule
from ..rule_sets import SHARED_RULE_SET_KEY, shared_rule_owners_q
from ..status_types import STATUS_LABELS, STATUS_PRECEDENCE
from .statistics import (
    TOP_N, UNASSIGNED_LABEL, _bucket_label, _counts_by_bucket_and_label, _helper_series, _percent,
)

# Statuses with their own column in the contributors table; the rest are "other".
OWNER_STATUS_COLUMNS = ('B', 'P', 'C')
NO_SOURCE_LABEL = '(none)'
# Sources named "<origin>:<username>" by the code that saved the rule; any
# other name is an imported rule list (clean.txt, malext.io, ...).
IMPORTS_ORIGIN = 'imported lists'
MATCH_TYPE_LABELS = dict(ClassificationRule.MATCH_TYPE_CHOICES)


def _counts(queryset, field):
    """``{value: count}`` of one field, counted in the database."""
    return {row[field]: row['n'] for row in queryset.values(field).annotate(n=Count('id')).order_by()}


def _rows(counts, total, order, label=None):
    """Table rows ``{key, label, count, pct}`` in `order`, skipping keys without rules."""
    return [
        {'key': key, 'label': label(key) if label else key, 'count': counts[key], 'pct': _percent(counts[key], total)}
        for key in order if counts.get(key)
    ]


def _source_origin(source_name):
    if not source_name:
        return NO_SOURCE_LABEL
    if ':' in source_name:
        return source_name.split(':', 1)[0]
    return IMPORTS_ORIGIN


def _source_tables(rules, total):
    """(origin rows, top source rows): per origin of `source_name`, and the
    TOP_N biggest sources with one "other" row for the rest."""
    by_source = sorted(
        ((name or NO_SOURCE_LABEL, count) for name, count in _counts(rules, 'source_name').items()),
        key=lambda item: (-item[1], item[0].lower()),
    )
    origins = {}
    for name, count in by_source:
        origin = _source_origin('' if name == NO_SOURCE_LABEL else name)
        origins[origin] = origins.get(origin, 0) + count
    origin_rows = [
        {'label': origin, 'count': count, 'pct': _percent(count, total)}
        for origin, count in sorted(origins.items(), key=lambda item: (-item[1], item[0].lower()))
    ]
    source_rows = [{'label': name, 'count': count, 'pct': _percent(count, total)} for name, count in by_source[:TOP_N]]
    rest = by_source[TOP_N:]
    if rest:
        count = sum(count for _, count in rest)
        source_rows.append({
            'label': f'other ({len(rest)} sources)', 'count': count, 'pct': _percent(count, total), 'other': True,
        })
    return origin_rows, source_rows


def _owner_rows(rules, added_in_range):
    """One row per owner: total, B / P / C / other and the rules added in the range."""
    owners = {}
    for row in rules.values('owner__username', 'status').annotate(n=Count('id')).order_by():
        username = (row['owner__username'] or '').strip() or UNASSIGNED_LABEL
        owner = owners.setdefault(username, {'username': username, 'total': 0, 'other': 0, 'added': 0,
                                             **{code: 0 for code in OWNER_STATUS_COLUMNS}})
        owner['total'] += row['n']
        owner[row['status'] if row['status'] in OWNER_STATUS_COLUMNS else 'other'] += row['n']
    for row in added_in_range.values('owner__username').annotate(n=Count('id')).order_by():
        username = (row['owner__username'] or '').strip() or UNASSIGNED_LABEL
        if username in owners:
            owners[username]['added'] += row['n']
    return [
        {**owner, 'statuses': [owner[code] for code in OWNER_STATUS_COLUMNS]}
        for owner in sorted(owners.values(), key=lambda owner: (-owner['total'], owner['username'].lower()))
    ]


def _shape_rows(rules, total):
    """Rule shapes that change how a rule is evaluated, each as a count of the set."""
    checks = (
        ('block rules', rules.filter(match_unit=ClassificationRule.MATCH_UNIT_BLOCK)),
        ('rules for every log type', rules.filter(all_log_types=True)),
        ('rules with fact conditions', rules.exclude(condition_key='')),
        ('whole-log alert rules', rules.filter(whole_log=True)),
    )
    rows = []
    for label, queryset in checks:
        count = queryset.count()
        rows.append({'label': label, 'count': count, 'pct': _percent(count, total)})
    return rows


def _shared_rules():
    """The enabled rules of the shared rule set, without the analyzer's owner join."""
    return _rule_set_rules(ClassificationRule, SHARED_RULE_SET_KEY).select_related(None)


def oldest_rule_date():
    """Local date the oldest rule of the shared set was created, or None: rules
    predate the upload snapshots, so "all time" must reach back to it."""
    oldest = _shared_rules().aggregate(first=Min('created_at'))['first']
    return timezone.localdate(oldest) if oldest is not None else None


def rules_stats(start_dt, end_dt, axis, granularity, tz):
    """The rules tab's context: headline counts, breakdowns of the shared set
    by status, match type, priority, shape, owner and source, and the rules
    added per bucket of the range."""
    rules = _shared_rules()
    total = rules.count()
    disabled = ClassificationRule.objects.filter(shared_rule_owners_q(), is_enabled=False).count()
    added_in_range = rules.filter(created_at__range=(start_dt, end_dt))

    status_counts = _counts(rules, 'status')
    statuses = _rows(status_counts, total, STATUS_PRECEDENCE, lambda code: STATUS_LABELS.get(code, code))
    match_types = _rows(
        _counts(rules, 'match_type'), total, list(MATCH_TYPE_LABELS), lambda key: MATCH_TYPE_LABELS[key],
    )
    priority_counts = _counts(rules, 'priority')
    priorities = _rows(priority_counts, total, sorted((p for p in priority_counts if p is not None), reverse=True))
    origins, sources = _source_tables(rules, total)

    added_counts = _counts_by_bucket_and_label(added_in_range, 'owner__username', granularity, tz)
    added_series = _helper_series(added_counts, axis, granularity)
    running = rules.filter(created_at__lt=start_dt).count()
    totals = []
    for bucket in axis:
        running += sum(by_bucket.get(bucket, 0) for by_bucket in added_counts.values())
        totals.append(running)
    total_series = {
        'days': [_bucket_label(bucket, granularity) for bucket in axis],
        'series': [{'label': 'rules (of those existing now)', 'data': totals}],
    }

    return {
        'headline': {
            'total': total,
            'malware': status_counts.get(ClassificationRule.STATUS_MALWARE, 0),
            'pup': status_counts.get(ClassificationRule.STATUS_PUP, 0),
            'clean': status_counts.get(ClassificationRule.STATUS_CLEAN, 0),
            'disabled': disabled,
            'added': added_in_range.count(),
        },
        'statuses': statuses,
        'match_types': match_types,
        'priorities': priorities,
        'shapes': _shape_rows(rules, total),
        'owners': _owner_rows(rules, added_in_range),
        'owner_status_columns': OWNER_STATUS_COLUMNS,
        'origins': origins,
        'sources': sources,
        'added_series': added_series,
        'total_series': total_series,
    }
