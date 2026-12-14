"""The spam filter's statistics page: what the spam rules caught and how often
a moderator restored a caught log (a false positive).

Everything comes from SpamFilterHit rows, which outlive the trashed logs
(purged after 7 days) and the rules (a deleted rule's hits keep its name).
"""

from collections import Counter

from django.db.models import Count, Max, Q

from ..forum_names import distinct_names, name_key
from ..models import SpamFilterHit, SpamFilterRule, UploadedLogStat
from .statistics import TRUNC_BY_GRANULARITY, _as_local_date, _bucket_label, _percent

TOP_N = 20
# The newest caught logs listed with the start of their content.
RECENT_N = 20
# Rules with their own line in the chart; the rest share "other".
CHART_RULES_TOP_N = 5
OTHER_LABEL = 'other rules'
RESTORED_LABEL = 'restored (false positives)'
DELETED_SUFFIX = ' (deleted)'
# (label, lower bound inclusive, upper bound exclusive or None)
LENGTH_BUCKETS = (
    ('< 100', 0, 100),
    ('100 - 1k', 100, 1_000),
    ('1k - 10k', 1_000, 10_000),
    ('10k - 100k', 10_000, 100_000),
    ('>= 100k', 100_000, None),
)


def _rule_label(rule_id, rule_name, names):
    """A hit's rule as shown: the rule's current name, or its stored name marked deleted."""
    if rule_id is not None and rule_id in names:
        return names[rule_id]
    return f'{rule_name}{DELETED_SUFFIX}'


def _rule_table(qs, names):
    """One row per rule (deleted rules grouped by their stored name), most hits first."""
    rows = {}
    grouped = (
        qs.values('rule_id', 'rule_name')
        .annotate(
            hits=Count('id'),
            restored=Count('id', filter=Q(restored_at__isnull=False)),
            last_hit=Max('created_at'),
        )
        .order_by()
    )
    for row in grouped:
        label = _rule_label(row['rule_id'], row['rule_name'], names)
        entry = rows.setdefault(label, {
            'label': label,
            'rule_id': row['rule_id'] if row['rule_id'] in names else None,
            'hits': 0, 'restored': 0, 'last_hit': None,
        })
        entry['hits'] += row['hits']
        entry['restored'] += row['restored']
        if entry['last_hit'] is None or row['last_hit'] > entry['last_hit']:
            entry['last_hit'] = row['last_hit']
    table = sorted(rows.values(), key=lambda r: (-r['hits'], r['label'].lower()))
    for entry in table:
        entry['false_positive_percent'] = _percent(entry['restored'], entry['hits'])
    return table


def _series(qs, axis, granularity, tz, names, charted_labels):
    """Spam caught per bucket: one line per charted rule, "other rules", and the restored ones."""
    trunc = TRUNC_BY_GRANULARITY[granularity]
    counts = {}
    rows = (
        qs.annotate(bucket=trunc('created_at', tzinfo=tz))
        .values('bucket', 'rule_id', 'rule_name')
        .annotate(n=Count('id'), restored=Count('id', filter=Q(restored_at__isnull=False)))
        .order_by()
    )
    for row in rows:
        if row['bucket'] is None:
            continue
        bucket = _as_local_date(row['bucket'], tz)
        label = _rule_label(row['rule_id'], row['rule_name'], names)
        if label not in charted_labels:
            label = OTHER_LABEL
        by_bucket = counts.setdefault(label, Counter())
        by_bucket[bucket] += row['n']
        counts.setdefault(RESTORED_LABEL, Counter())[bucket] += row['restored']
    labels = list(charted_labels)
    if OTHER_LABEL in counts:
        labels.append(OTHER_LABEL)
    if sum(counts.get(RESTORED_LABEL, Counter()).values()):
        labels.append(RESTORED_LABEL)
    return {
        'days': [_bucket_label(bucket, granularity) for bucket in axis],
        'series': [
            {'label': label, 'data': [counts.get(label, Counter()).get(bucket, 0) for bucket in axis]}
            for label in labels
        ],
    }


def _top(qs, field):
    rows = qs.exclude(**{field: ''}).values(field).annotate(n=Count('id')).order_by('-n', field)[:TOP_N]
    return [{'name': row[field], 'count': row['n']} for row in rows]


def _top_forum_names(qs):
    """_top of the forum usernames, one row per forum user (names ignore case),
    shown in the spelling most of its hits carry."""
    spellings = {}
    rows = qs.exclude(forum_username='').values('forum_username').annotate(n=Count('id')).order_by()
    for row in rows:
        spellings.setdefault(name_key(row['forum_username']), {})[row['forum_username']] = row['n']
    users = [(distinct_names(counts)[0], sum(counts.values())) for counts in spellings.values()]
    users.sort(key=lambda user: (-user[1], user[0]))
    return [{'name': name, 'count': count} for name, count in users[:TOP_N]]


def _length_buckets(qs):
    aggregates = {}
    for index, (_label, low, high) in enumerate(LENGTH_BUCKETS):
        condition = Q(content_length__gte=low)
        if high is not None:
            condition &= Q(content_length__lt=high)
        aggregates[f'b{index}'] = Count('id', filter=condition)
    counts = qs.aggregate(**aggregates)
    total = sum(counts.values())
    return [
        {'label': label, 'count': counts[f'b{index}'], 'percent': _percent(counts[f'b{index}'], total)}
        for index, (label, _low, _high) in enumerate(LENGTH_BUCKETS)
    ]


def _recent(qs, names):
    """The newest RECENT_N hits, with the start of their log's content."""
    rows = qs.order_by('-created_at', '-id').values(
        'created_at', 'rule_id', 'rule_name', 'upload_id', 'upload_id_text', 'forum_username', 'log_type',
        'content_length', 'content_excerpt', 'restored_at',
    )[:RECENT_N]
    return [
        dict(
            row,
            rule_label=_rule_label(row['rule_id'], row['rule_name'], names),
            # The log is still there (in the trash, or restored) until it is purged.
            log_exists=row['upload_id'] is not None,
            truncated=row['content_length'] > len(row['content_excerpt']),
        )
        for row in rows
    ]


def spam_stats(start_dt, end_dt, axis, granularity, tz):
    """Everything the spam statistics page shows, as one dict."""
    qs = SpamFilterHit.objects.filter(created_at__range=(start_dt, end_dt))
    names = dict(SpamFilterRule.objects.values_list('id', 'name'))

    totals = qs.aggregate(
        caught=Count('id'),
        at_upload=Count('id', filter=Q(source=SpamFilterHit.SOURCE_UPLOAD)),
        retroactive=Count('id', filter=Q(source=SpamFilterHit.SOURCE_RETROACTIVE)),
        restored=Count('id', filter=Q(restored_at__isnull=False)),
        # Caught at upload and still spam: these have no stats row. A restored
        # one has one again, and logs trashed later lose theirs.
        spam_uploads=Count('id', filter=Q(source=SpamFilterHit.SOURCE_UPLOAD, restored_at__isnull=True)),
    )
    kept_uploads = UploadedLogStat.objects.filter(created_at__range=(start_dt, end_dt)).count()
    rules = _rule_table(qs, names)
    charted = [row['label'] for row in rules[:CHART_RULES_TOP_N]]
    return {
        'caught': totals['caught'],
        'at_upload': totals['at_upload'],
        'retroactive': totals['retroactive'],
        'restored': totals['restored'],
        'false_positive_percent': _percent(totals['restored'], totals['caught']),
        'upload_share_percent': _percent(totals['spam_uploads'], totals['spam_uploads'] + kept_uploads),
        'rules': rules,
        'series': _series(qs, axis, granularity, tz, names, charted),
        'usernames': _top_forum_names(qs),
        'filenames': _top(qs, 'original_filename'),
        'log_types': _top(qs, 'log_type'),
        'lengths': _length_buckets(qs),
        'recent': _recent(qs, names),
    }
