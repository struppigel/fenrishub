"""Forum usernames are case-insensitive: "Bob" and "bob" are one forum user.

The spelling as typed is stored and shown; every comparison of two forum
usernames goes through these helpers. In queries, `name_q` compares
LOWER(field) with LOWER(name), both lowered by the database: Python's lower()
differs from Postgres' for some letters (Turkish dotted I, Greek final sigma),
and a name must always match its own spelling. The functional Lower indexes on
the username columns serve these lookups. In Python, `name_key` groups names.
"""

from collections import Counter

from django.db.models import CharField, Count, Q, Value
from django.db.models.functions import Lower

# `<field>__lower` / `<field>__lower__in` on any CharField.
CharField.register_lookup(Lower)


def name_key(value):
    """The comparison key of a forum username: stripped and lowercased; '' for none."""
    return (value or '').strip().lower()


def name_q(field, names):
    """Q for rows whose `field` is any of `names` (a str or an iterable of
    spellings, not keys), ignoring case; matches nothing for no names."""
    if isinstance(names, str):
        names = [names]
    spellings = sorted({(name or '').strip() for name in names or ()} - {''})
    if not spellings:
        return Q(pk__in=[])
    return Q(**{f'{field}__lower__in': [Lower(Value(name)) for name in spellings]})


def distinct_names(names):
    """One spelling per forum user, sorted case-insensitively: the spelling seen
    most often (ties: the first seen). `names` is an iterable of names or a
    {name: count} mapping."""
    counts = Counter()
    first_seen = {}
    pairs = names.items() if hasattr(names, 'items') else ((name, 1) for name in names)
    for name, count in pairs:
        if not name:
            continue
        counts[name] += count
        first_seen.setdefault(name, len(first_seen))
    best = {}
    for name in sorted(counts, key=lambda n: (-counts[n], first_seen[n])):
        best.setdefault(name_key(name), name)
    return sorted(best.values(), key=lambda n: (name_key(n), n))


def distinct_names_of(queryset, field):
    """distinct_names of a queryset's `field`: one spelling per forum user, the
    one most of its rows carry."""
    # Ordered, so a tie between spellings resolves the same way on every request.
    rows = queryset.order_by(field).values(field).annotate(n=Count('pk')).values_list(field, 'n')
    return distinct_names(dict(rows))


def spelled_as(name, names):
    """`name` as `names` spell it (a ?u= filter shown selected in a dropdown of
    distinct_names), or `name` itself if none of them is the same user."""
    key = name_key(name)
    return next((candidate for candidate in names if name_key(candidate) == key), name)
