"""Placeholders in the description of alert rules, filled with data from the log.

    Disk {disk} has bad blocks. Line: {LINE}

- ``{LINE}``: the whole line with the match (every match type),
- ``{MATCH}``: only the matched text (every match type; the line for exact and
  parsed rules, the path for file path rules),
- ``{1}``, ``{2}`` ...: a group of a regex rule, or of what a script rule set
  ``groups`` to,
- ``{name}``: a named group ``(?P<name>...)``, or a key of a script's ``groups``.

`collect` reads the values of one match, `merge` combines those of several
matches (all lines and rules raising the same alert) and `fill` writes them
into the description: each placeholder becomes the list of its unique values.
Values are text from the log: untrusted, shown as text only.

A leaf module: no app imports.
"""
import re
from collections.abc import Iterator, Mapping
from itertools import islice

LINE = 'LINE'
MATCH = 'MATCH'
BUILTINS = frozenset({LINE, MATCH})

PLACEHOLDER_RE = re.compile(r'\{([1-9]\d?|[A-Za-z_]\w*)\}')

MAX_VALUE_LENGTH = 300
MAX_VALUES = 10
# What a script may hand over: more hits than this are not read.
MAX_SCRIPT_HITS = 1000


def placeholders(description) -> frozenset:
    """The names of the placeholders in a description."""
    if not description or '{' not in description:
        return frozenset()
    return frozenset(PLACEHOLDER_RE.findall(description))


def _add(values, wanted, name, value):
    """Record `value` for placeholder `name`, once, cut to MAX_VALUE_LENGTH."""
    if name not in wanted or value is None:
        return
    text = str(value).strip()
    if not text:
        return
    if len(text) > MAX_VALUE_LENGTH:
        text = text[:MAX_VALUE_LENGTH] + '...'
    values.setdefault(name, {})[text] = None


def lines_spanned(text, start, end) -> str:
    """The whole lines of `text` that [start, end) lies in."""
    if end > start and text[end - 1] == '\n':
        end -= 1    # a match ending with a line break does not reach the next line
    first = text.rfind('\n', 0, start) + 1
    last = text.find('\n', max(end, first))
    return text[first:] if last == -1 else text[first:last]


def _add_match(values, wanted, match, text):
    """Record what a regex match in `text` gives."""
    if LINE in wanted:
        _add(values, wanted, LINE, lines_spanned(text, match.start(), match.end()))
    _add(values, wanted, MATCH, match.group(0))
    for number, group in enumerate(match.groups(), start=1):
        _add(values, wanted, str(number), group)
    for name, group in match.groupdict().items():
        if name not in BUILTINS:
            _add(values, wanted, name, group)


def _is_plain(value) -> bool:
    return value is None or isinstance(value, (str, int, float))


def _add_script_hit(values, wanted, hit, line):
    """Record one hit of a script: a re match, a dict, a list of texts or a text."""
    if isinstance(hit, re.Match):
        _add_match(values, wanted, hit, hit.string)
        if line is not None and LINE in wanted:
            values[LINE] = {}
            _add(values, wanted, LINE, line)
        return
    named = {}
    if isinstance(hit, Mapping):
        named = {str(key): value for key, value in hit.items()}
    elif isinstance(hit, (list, tuple)):
        named = {str(number): value for number, value in enumerate(hit, start=1)}
    elif _is_plain(hit) and hit is not None:
        named = {'1': hit}
    for name, value in named.items():
        for item in value if isinstance(value, (list, tuple, set, frozenset)) else (value,):
            if _is_plain(item):
                _add(values, wanted, name, item)
    if line is not None:
        for name in BUILTINS - named.keys():
            _add(values, wanted, name, line)


def script_values(wanted, groups, line=None) -> dict:
    """The values of a script's `groups`: a re match, a dict, a list / tuple of
    texts (one hit each), or several of them in a list or iterator. `line` is
    the tested line, None for a whole-log script. Never raises: `groups` comes
    from a rule's own code."""
    values = {}
    try:
        several = isinstance(groups, Iterator) or (
            isinstance(groups, (list, tuple)) and groups and not all(_is_plain(item) for item in groups)
        )
        hits = list(islice(groups, MAX_SCRIPT_HITS)) if several else [groups]
        for hit in hits:
            _add_script_hit(values, wanted, hit, line)
    except Exception:  # noqa: BLE001 - whatever the script built, the alert still fires
        pass
    if line is not None:
        for name in BUILTINS & wanted - values.keys():
            _add(values, wanted, name, line)
    return values


def collect(wanted, match_type, text, *, source_text='', compiled=None, groups=None, path_in=None) -> dict:
    """``{placeholder: {value: None}}`` (ordered, unique) of one rule's match in
    `text`: a line, a block (its lines joined by line breaks) or a whole log.

    `compiled` is a regex rule's pattern, `groups` a script rule's `groups`, and
    `path_in(line)` gives the text of a file path rule's path in a line, or None.
    """
    values = {}
    if match_type == 'regex' and compiled is not None:
        for match in compiled.finditer(text):
            _add_match(values, wanted, match, text)
    elif match_type == 'script':
        return script_values(wanted, groups, text)
    elif match_type == 'substring' and source_text:
        _add(values, wanted, MATCH, source_text)
        start = text.find(source_text) if LINE in wanted else -1
        while start != -1:
            end = start + len(source_text)
            _add(values, wanted, LINE, lines_spanned(text, start, end))
            start = text.find(source_text, end)
    elif match_type == 'filepath' and path_in is not None:
        for line in text.split('\n'):
            path = path_in(line)
            if path:
                _add(values, wanted, MATCH, path)
                _add(values, wanted, LINE, line)
    else:
        _add(values, wanted, MATCH, text)
        _add(values, wanted, LINE, text)
    return values


def merge(values, more) -> None:
    """Add the values `more` to `values`, in place."""
    for name, found in more.items():
        values.setdefault(name, {}).update(found)


def _value_list(name, found) -> str:
    shown = list(found)[:MAX_VALUES]
    if len(found) > len(shown):
        shown.append(f'+{len(found) - len(shown)} more')
    return ('\n' if name == LINE else ', ').join(shown)


def fill(description, values) -> str:
    """`description` with each placeholder replaced by the list of its values.
    One without any value stays as written, like the placeholders of speeches."""
    def value_of(match):
        found = values.get(match.group(1))
        return _value_list(match.group(1), found) if found else match.group(0)

    return PLACEHOLDER_RE.sub(value_of, description)


def unknown_placeholders(description, match_type, patterns) -> list:
    """The placeholders of a description that the rule can never fill: names
    other than LINE and MATCH that some regex of `patterns` has no group for,
    or any on a match type without groups. A script's are not known."""
    names = sorted(placeholders(description) - BUILTINS)
    if not names or match_type == 'script':
        return []
    if match_type != 'regex':
        return names
    known = None
    for pattern in patterns:
        try:
            compiled = re.compile(pattern)
        except re.error:
            continue
        groups = {str(number) for number in range(1, compiled.groups + 1)} | set(compiled.groupindex)
        known = groups if known is None else known & groups
    return [] if known is None else [name for name in names if name not in known]


def placeholder_warning(status, description, match_type, patterns):
    """A message about placeholders an alert rule can never fill, or None."""
    if status != 'A':
        return None
    unknown = unknown_placeholders(description, match_type, patterns)
    if not unknown:
        return None
    names = ', '.join('{%s}' % name for name in unknown)
    if match_type == 'regex':
        return f'The regex has no group for {names}: it stays in the alert text as written.'
    return f'Only regex and script rules can fill {names}: it stays in the alert text as written.'
