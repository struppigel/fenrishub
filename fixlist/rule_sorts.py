"""The orders a list of classification rules can be sorted in: one table for
the rules page and the token API, so both list rules the same way."""

from .rule_usage import with_log_count

RULE_SORTS = {
    'recent': ('-updated_at',),
    'created': ('-created_at',),
    'status': ('status', 'match_type', 'source_text'),
    'priority': ('-priority', 'status', 'match_type', 'source_text'),
    # Most logs decided first (rule_usage.with_log_count).
    'usage': ('-log_count', '-updated_at'),
}
DEFAULT_RULE_SORT = 'recent'


def sort_rules(rules, sort):
    """`rules` (a ClassificationRule queryset) in the order of RULE_SORTS[sort],
    ties broken by pk. 'usage' counts the logs each rule decides, unless the
    queryset already carries `log_count` (rule_usage.without_hits)."""
    if sort == 'usage' and 'log_count' not in rules.query.annotations:
        rules = with_log_count(rules)
    return rules.order_by(*RULE_SORTS[sort], 'pk')
