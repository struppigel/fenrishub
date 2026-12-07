"""How many logs each classification rule decides, from the rule hits stored
with the analyses (UploadedLogRuleHit).

A rule is counted in its own rule set (rule_sets.home_rule_set_key): the
shared one for an owner in shared mode, else the owner's private one. Only
logs out of the trash with a fresh analysis there count (fresh as in
tagging._fresh_analyses). The hits are a snapshot of when each log was last
analyzed: editing a rule changes them only once the logs are analyzed again.
"""

from django.db.models import Count, Exists, F, IntegerField, OuterRef, Q, Value

from .models import ClassificationRule, UploadedLog, UploadedLogRuleHit
from .rule_sets import SHARED_RULE_SET_KEY, home_key_expression, home_rule_set_key


def _fresh_analysis_pks():
    from .tagging import fresh_analyses_any_key

    return fresh_analyses_any_key(UploadedLog.objects.live()).values('pk')


def _fresh_hits():
    """Rule hits of fresh analyses of live logs."""
    return UploadedLogRuleHit.objects.filter(analysis__in=_fresh_analysis_pks())


def _by_home_key(rules):
    """``{rule set key: [rule pk]}`` of `rules` (owners' profiles selected)."""
    grouped = {}
    for rule in rules:
        grouped.setdefault(home_rule_set_key(rule.owner), []).append(rule.pk)
    return grouped


def rule_log_counts(rules):
    """``{rule pk: number of logs it decides}`` for `rules`, in one query
    however many rule sets they belong to. Pass rules with
    `owner__fenris_profile` selected."""
    home_keys = {rule.pk: home_rule_set_key(rule.owner) for rule in rules}
    counts = dict.fromkeys(home_keys, 0)
    if not home_keys:
        return counts
    # (analysis, rule) and (upload, rule set) are unique: rows are logs. Each
    # rule is counted per rule set; only its home set's count is kept.
    rows = (
        _fresh_hits().filter(rule_id__in=home_keys)
        .order_by().values('rule_id', 'analysis__rule_set_key').annotate(logs=Count('pk'))
        .values_list('rule_id', 'analysis__rule_set_key', 'logs')
    )
    for rule_pk, key, logs in rows:
        if key == home_keys[rule_pk]:
            counts[rule_pk] = logs
    return counts


def attach_log_counts(rules):
    """`rules` as a list, each with `log_count`: kept where the query
    annotated it (with_log_count, without_hits), else from rule_log_counts."""
    rules = list(rules)
    missing = [rule for rule in rules if not hasattr(rule, 'log_count')]
    if missing:
        counts = rule_log_counts(missing)
        for rule in missing:
            rule.log_count = counts[rule.pk]
    return rules


def _counted_until(rule_set_key):
    """When the median fresh analysis of a rule set was made: a rule saved
    later took part in fewer than half of the analyses its count reads. None
    when the set has no fresh analysis."""
    from .tagging import fresh_analyses_any_key

    fresh = fresh_analyses_any_key(UploadedLog.objects.live()).filter(rule_set_key=rule_set_key)
    total = fresh.count()
    # Newest first: a rule saved after the one at (total - 1) // 2 is in at
    # most that many analyses, fewer than half. One row or none: a log
    # trashed since the count leaves fewer.
    median = list(fresh.order_by('-updated_at').values_list('updated_at', flat=True)[
        (total - 1) // 2:(total - 1) // 2 + 1
    ]) if total else []
    return median[0] if median else None


def mark_not_counted_yet(rules):
    """Set `not_counted_yet` on each of `rules` (with `log_count`): it decides
    no log, but was saved after most of its rule set's logs were last
    analyzed, so the count does not say much yet; a rescan counts it. Needs
    the owners' profiles, like rule_log_counts, unless the rules carry
    `_home_key`. Two queries per rule set with such a rule. Returns `rules`."""
    uncounted = [rule for rule in rules if not rule.log_count]
    for rule in rules:
        rule.not_counted_yet = False
    if not uncounted:
        return rules
    keys = {
        rule.pk: getattr(rule, '_home_key', None) or home_rule_set_key(rule.owner) for rule in uncounted
    }
    until = {key: _counted_until(key) for key in set(keys.values())}
    for rule in uncounted:
        counted_until = until[keys[rule.pk]]
        rule.not_counted_yet = counted_until is None or rule.updated_at > counted_until
    return rules


def _with_home_key(rules):
    if '_home_key' in rules.query.annotations:
        return rules
    return rules.annotate(_home_key=home_key_expression())


def with_log_count(rules):
    """`rules` (a ClassificationRule queryset) annotated with `log_count`.

    One grouped join over every rule's hits, not a count subquery per rule:
    run once per rule, Postgres tests the freshness of every analysis again
    each time (minutes over tens of thousands of rules). The IN over the
    fresh analyses is uncorrelated, so it is hashed once.
    """
    return _with_home_key(rules).annotate(log_count=Count('log_hits', filter=Q(
        log_hits__analysis__in=_fresh_analysis_pks(),
        log_hits__analysis__rule_set_key=F('_home_key'),
    )))


def without_hits(rules):
    """The rules of `rules` that decide no log, annotated with their
    `log_count` of 0 (so nothing counts them again, nor sorts them by it)."""
    own_set_hits = _fresh_hits().filter(rule=OuterRef('pk'), analysis__rule_set_key=OuterRef('_home_key'))
    return _with_home_key(rules).filter(~Exists(own_set_hits)).annotate(
        log_count=Value(0, output_field=IntegerField()),
    )


def logs_deciding_rules(rule_ids, candidates):
    """The uploads among `candidates` whose analysis credits every rule in `rule_ids`.

    Returns ``(upload_pks, unanalyzed_count)`` like tagging.logs_with_tags:
    the matches in the order of `candidates`, and how many analyzable
    candidates had no fresh shared analysis to read. Each rule is looked up
    in its own rule set, never the viewer's, so the logs are those its count
    says. Logs without an analysis in a private rule set are not reported:
    only its owner's logs get one, and nobody else can change that.
    """
    from .tagging import _fresh_analyses, count_unanalyzed

    rule_ids = list(dict.fromkeys(rule_ids))
    candidate_pks = list(candidates.values_list('pk', flat=True))
    if not rule_ids:
        return candidate_pks, 0
    rules = ClassificationRule.objects.filter(pk__in=rule_ids).select_related('owner__fenris_profile')
    matched = None
    shared_analyzed = None
    for key, rule_pks in _by_home_key(rules).items():
        fresh = _fresh_analyses(candidates, key)
        # From the rules' hits (the (rule, analysis) index), not every hit of every analysis.
        key_matched = set(
            UploadedLogRuleHit.objects.filter(rule_id__in=rule_pks, analysis__in=fresh.values('pk'))
            .order_by().values('analysis__upload_id').annotate(found=Count('rule_id', distinct=True))
            .filter(found=len(rule_pks)).values_list('analysis__upload_id', flat=True)
        )
        matched = key_matched if matched is None else matched & key_matched
        if key == SHARED_RULE_SET_KEY:
            shared_analyzed = set(fresh.values_list('upload_id', flat=True))
    unanalyzed = 0 if shared_analyzed is None else count_unanalyzed(candidates, shared_analyzed)
    return [pk for pk in candidate_pks if pk in (matched or ())], unanalyzed


def first_decided_line(payload, rule_ids):
    """The text of the first line of an analysis payload one of `rule_ids` decided, or None."""
    wanted = set(rule_ids)
    for line in (payload or {}).get('lines') or []:
        if wanted.intersection(line.get('rule_ids') or ()):
            return line.get('line')
    return None
