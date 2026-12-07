"""Facts outside the analyzer: their names in served analyses, keeping the
rule bucket cache in step with what finds them, and the checks behind
editing and deleting them.

Not to be confused with tool_log_facts (text parsing of FRST Search,
Shortcut and Fixlog logs for correlations).
"""

import json

from django.db import IntegrityError, transaction

from .models import Fact, FactRule, FactTagSource, RuleCondition, RuleTag

DUPLICATE_CONDITIONS_ERROR = (
    'A rule with this status, match type, source text and the same conditions already exists.'
)


class ConditionSpec(tuple):
    """(fact_id, polarity, scope, tag_id) of one condition: on a fact
    (tag_id None) or on a tag (fact_id None)."""
    __slots__ = ()

    def __new__(cls, fact_id, polarity, scope, tag_id=None):
        return super().__new__(cls, (fact_id, polarity, scope, tag_id))

    fact_id = property(lambda self: self[0])
    polarity = property(lambda self: self[1])
    scope = property(lambda self: self[2])
    tag_id = property(lambda self: self[3])

    @property
    def is_tag(self):
        return self[3] is not None


def condition_key_for(specs) -> str:
    """The fixed text form of a set of conditions: "r12l,f7b,rt3l" (polarity,
    fact id - or "t" and a tag id - scope), sorted; '' for none.
    ClassificationRule.condition_key."""
    return ','.join(sorted(
        f'{spec.polarity[0]}{"t" + str(spec.tag_id) if spec.is_tag else spec.fact_id}{spec.scope[0]}'
        for spec in specs
    ))


def _payload_id(item, id_key, name_key, model, kind):
    """`(id, error)` of the fact or tag an editor/API condition names: by
    `id_key`, or by name under `name_key` (case-insensitive). (None, None)
    when it names none."""
    value = item.get(id_key)
    if value is None and isinstance(item.get(name_key), str) and item[name_key].strip():
        name = item[name_key].strip()
        value = model.objects.filter(name__iexact=name).values_list('pk', flat=True).first()
        if value is None:
            return None, f'Unknown {kind}: {name[:64]}.'
    if isinstance(value, str) and value.isdigit():
        value = int(value)
    if value is not None and (not isinstance(value, int) or isinstance(value, bool)):
        return None, 'Choose a fact or tag for every condition.'
    return value, None


def conditions_from_payload(raw):
    """(specs, error) from the rule editor's JSON list of conditions:
    [{fact_id or tag_id, polarity, scope}]. Validates shape and values, not
    the rule. The token API may name the fact or tag instead (`fact` / `tag`,
    case-insensitive)."""
    try:
        items = json.loads(raw or '[]') if isinstance(raw, str) else raw
    except ValueError:
        return None, 'The conditions could not be read.'
    if not isinstance(items, list):
        return None, 'The conditions could not be read.'
    polarities = dict(RuleCondition.POLARITY_CHOICES)
    scopes = dict(RuleCondition.SCOPE_CHOICES)
    specs = []
    for item in items:
        if not isinstance(item, dict):
            return None, 'The conditions could not be read.'
        fact_id, error = _payload_id(item, 'fact_id', 'fact', Fact, 'fact')
        if error:
            return None, error
        tag_id, error = _payload_id(item, 'tag_id', 'tag', RuleTag, 'tag')
        if error:
            return None, error
        if (fact_id is None) == (tag_id is None):
            return None, 'Choose a fact or tag for every condition.'
        polarity = item.get('polarity') or RuleCondition.POLARITY_REQUIRE
        scope = item.get('scope') or RuleCondition.SCOPE_LOG
        if polarity not in polarities or scope not in scopes:
            return None, 'Unknown polarity or scope in a condition.'
        specs.append(ConditionSpec(fact_id, polarity, scope, tag_id))
    return specs, None


def conditions_error(specs, *, whole_log: bool) -> str | None:
    """Why a rule cannot have these conditions, or None."""
    if len(specs) > RuleCondition.MAX_PER_RULE:
        return f'A rule can have at most {RuleCondition.MAX_PER_RULE} conditions.'
    fact_ids = [spec.fact_id for spec in specs if not spec.is_tag]
    tag_ids = [spec.tag_id for spec in specs if spec.is_tag]
    if len(set(fact_ids)) != len(fact_ids):
        return 'A fact can be in only one condition of a rule.'
    if len(set(tag_ids)) != len(tag_ids):
        return 'A tag can be in only one condition of a rule.'
    if whole_log and any(spec.scope != RuleCondition.SCOPE_LOG for spec in specs):
        return 'A whole-log rule has no line: its conditions can only look anywhere in the log.'
    if fact_ids and Fact.objects.filter(pk__in=fact_ids).count() != len(set(fact_ids)):
        return 'A condition names a fact that no longer exists.'
    if tag_ids and RuleTag.objects.filter(pk__in=tag_ids).count() != len(set(tag_ids)):
        return 'A condition names a tag that no longer exists.'
    return None


def rule_condition_specs(rule):
    return [ConditionSpec(c.fact_id, c.polarity, c.scope, c.tag_id) for c in rule.conditions.all()]


def set_rule_conditions(rule, specs):
    """Replace a saved rule's conditions and its condition_key.

    Raises ValueError(DUPLICATE_CONDITIONS_ERROR) when another rule of the
    owner already has the same identity with these conditions."""
    from .analyzer import invalidate_rule_buckets_cache

    key = condition_key_for(specs)
    try:
        with transaction.atomic():
            if rule.condition_key != key:
                rule.condition_key = key
                rule.save(update_fields=['condition_key', 'updated_at'])
            RuleCondition.objects.filter(rule=rule).delete()
            RuleCondition.objects.bulk_create([
                RuleCondition(
                    rule=rule, fact_id=spec.fact_id, tag_id=spec.tag_id, polarity=spec.polarity, scope=spec.scope,
                )
                for spec in specs
            ])
    except IntegrityError:
        raise ValueError(DUPLICATE_CONDITIONS_ERROR) from None
    invalidate_rule_buckets_cache(None)


def attach_fact_info(payload):
    """The analysis payload with each found fact's name and description added
    (a shallow copy; the payload itself is not changed). The stored payload
    holds only fact ids, so a renamed fact shows its new name without
    re-analysis; a deleted one is left out."""
    if not isinstance(payload, dict):
        return payload
    found = payload.get('facts')
    if not found:
        return payload
    by_id = {
        fact.pk: fact
        for fact in Fact.objects.filter(pk__in=[item.get('id') for item in found if isinstance(item, dict)])
    }
    served = []
    for item in found:
        fact = by_id.get(item.get('id')) if isinstance(item, dict) else None
        if fact is None:
            continue
        served.append({**item, 'name': fact.name, 'description': fact.description})
    return {**payload, 'facts': served}


# --- Facts stored with analyses (UploadedLogFact) ---------------------------
#
# The rows are a snapshot of when each log was last analyzed. They are read
# from the cached analysis a tag search reads (tagging._searched_rows): fresh
# for the log's current content and payload format, the viewer's rule set
# first, then the shared one for logs the viewer has none for (never for a
# restricted helper). Like the tag search, the payload's log type is not
# compared.

def parse_fact_ids(values):
    """Ids of existing facts among `values` (strings or ints), in their given order."""
    from .tagging import parse_ids

    return parse_ids(values, Fact.objects)


def unanalyzed_filter(tag_ids, fact_ids, rule_ids=()):
    """What logs without a fresh analysis were not searched for, as the
    unanalyzed note words it: the kinds searched, joined by "or" ("tags" when none)."""
    kinds = [name for name, ids in (('tags', tag_ids), ('facts', fact_ids), ('rules', rule_ids)) if ids]
    return ' or '.join(kinds) or 'tags'


def _searched_analyses(candidates, rule_set_key):
    from .rule_sets import is_restricted_key
    from .tagging import _searched_rows

    return _searched_rows(candidates, rule_set_key, is_restricted_key(rule_set_key))


def logs_with_facts(fact_ids, rule_set_key, candidates):
    """The uploads among `candidates` whose analysis found every fact in `fact_ids`.

    Returns ``(upload_pks, unanalyzed_count)`` like tagging.logs_with_tags:
    the matching primary keys in the order of `candidates`, and how many
    analyzable candidates had no fresh cached analysis to read.
    """
    from django.db.models import Count, Q

    from .tagging import count_unanalyzed

    fact_ids = list(dict.fromkeys(fact_ids))
    candidate_pks = list(candidates.values_list('pk', flat=True))
    if not fact_ids:
        return candidate_pks, 0
    analyzed = set()
    matched = set()
    found = Count('fact_rows__fact', filter=Q(fact_rows__fact__in=fact_ids), distinct=True)
    for analyses in _searched_analyses(candidates, rule_set_key):
        # One query per row set: every analyzed log, with how many of the facts it has.
        for upload_pk, count in analyses.annotate(_found=found).values_list('upload_id', '_found'):
            analyzed.add(upload_pk)
            if count == len(fact_ids):
                matched.add(upload_pk)
    return [pk for pk in candidate_pks if pk in matched], count_unanalyzed(candidates, analyzed)


def _stored_fact_rows(upload_pks, rule_set_key, fact_ids=None):
    """``(upload_pk, fact_id, line_index, line_no)`` of the fact rows of each
    upload's searched analysis; only `fact_ids` when given."""
    from .models import UploadedLog, UploadedLogFact

    upload_pks = list(upload_pks)
    if not upload_pks or (fact_ids is not None and not fact_ids):
        return []
    candidates = UploadedLog.objects.filter(pk__in=upload_pks)
    rows = []
    for analyses in _searched_analyses(candidates, rule_set_key):
        found = UploadedLogFact.objects.filter(analysis__in=analyses.values('pk'))
        if fact_ids is not None:
            found = found.filter(fact_id__in=list(fact_ids))
        rows.extend(found.values_list('analysis__upload_id', 'fact_id', 'line_index', 'line_no'))
    return rows


def facts_found_by_upload(upload_pks, rule_set_key, fact_ids=None):
    """``{upload_pk: [{id, name, line_count, line_indexes, line_nos, wholelog}]}``:
    the facts stored for each log (only `fact_ids` when given), by name. A
    fixed number of queries for any number of logs; a log without a fresh
    cached analysis gets none."""
    upload_pks = list(upload_pks)
    by_upload = {pk: {} for pk in upload_pks}
    for upload_pk, fact_id, line_index, line_no in _stored_fact_rows(upload_pks, rule_set_key, fact_ids):
        entry = by_upload[upload_pk].setdefault(fact_id, {'lines': [], 'wholelog': False})
        if line_index is None:
            entry['wholelog'] = True
        else:
            entry['lines'].append((line_index, line_no))
    names = dict(
        Fact.objects.filter(pk__in={fact_id for found in by_upload.values() for fact_id in found})
        .values_list('pk', 'name')
    )
    result = {}
    for upload_pk, found in by_upload.items():
        items = []
        for fact_id, entry in found.items():
            if fact_id not in names:
                continue
            lines = sorted(entry['lines'])
            items.append({
                'id': fact_id,
                'name': names[fact_id],
                'line_count': len(lines),
                'line_indexes': [index for index, _no in lines],
                'line_nos': [no for _index, no in lines],
                'wholelog': entry['wholelog'],
            })
        result[upload_pk] = sorted(items, key=lambda item: item['name'].lower())
    return result



def invalidate_if_tags_referenced(tag_ids):
    """Rule tag membership changed for `tag_ids`. When a fact counts one of
    these tags, or a rule condition names one, the rules feeding it changed,
    so drop the rule buckets.

    Needed because tags are put on rules with bulk_create, which sends no
    m2m_changed signal."""
    tag_ids = {tag_id for tag_id in (tag_ids or ()) if tag_id is not None}
    if not tag_ids:
        return False
    if not (
        FactTagSource.objects.filter(tag_id__in=tag_ids).exists()
        or RuleCondition.objects.filter(tag_id__in=tag_ids).exists()
    ):
        return False
    from .analyzer import invalidate_rule_buckets_cache

    invalidate_rule_buckets_cache(None)
    return True


def facts_blocking_tag_delete(tag):
    """The facts whose tag sources use `tag` (FactTagSource.tag is PROTECT)."""
    return list(Fact.objects.filter(tag_sources__tag=tag).distinct().order_by('name'))


def rules_blocking_tag_delete(tag):
    """The rules with a condition on `tag` (RuleCondition.tag is PROTECT)."""
    from .models import ClassificationRule

    return list(ClassificationRule.objects.filter(conditions__tag=tag).distinct().order_by('pk'))


def fact_delete_error(fact, user):
    """Why `user` may not delete `fact`, or '' if they may.

    A fact can only go once no rule condition uses it; then its owner-less
    parts (tag sources) and its fact rules go with it, so the user must own
    all of those rules (superusers may delete any unused fact)."""
    if RuleCondition.objects.filter(fact=fact).exists():
        return 'Rules have conditions on this fact; remove those conditions first.'
    if user.is_superuser:
        return ''
    if FactRule.objects.filter(fact=fact).exclude(owner=user).exists():
        return 'Other helpers have fact rules for this fact; only they or a superuser can delete it.'
    return ''
