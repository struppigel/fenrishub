"""Where a log's facts were found: the lines of each fact, and whether it is
a fact about the whole log. Beside them, the same for tags, which rule
conditions can name too (`tags`, a FactIndex of tag ids).

Filled while the analyzer scans a log (fact rules, tag sources, whole-log
rules) and frozen before conditional rules read it. Lines are analyzed-line
indexes (the position in the payload's `lines`); the log page's line numbers
are only added for display. Pure, no app imports.
"""


class FactIndex:
    __slots__ = ('_lines', '_wholelog', '_tags')

    def __init__(self):
        self._lines = {}        # fact id -> [index, ...] in scan order, no repeats
        self._wholelog = set()  # fact ids found by whole-log rules
        self._tags = None       # FactIndex of tag ids, made on first use

    @property
    def tags(self):
        """Where tags were found, as a FactIndex of tag ids. Not in `payload`."""
        if self._tags is None:
            self._tags = FactIndex()
        return self._tags

    @classmethod
    def from_payload(cls, items):
        """The index a cached analysis payload's `facts` describe (see payload)."""
        index = cls()
        for item in items or ():
            if not isinstance(item, dict) or not _is_int(item.get('id')):
                continue
            for line in item.get('line_indexes') or ():
                if _is_int(line) and line >= 0:
                    index.add(item['id'], line)
            if item.get('wholelog'):
                index.add(item['id'])
        return index

    def add(self, fact_id, index=None):
        """Record `fact_id` on analyzed line `index`, or (None) for the whole log."""
        if index is None:
            self._wholelog.add(fact_id)
            return
        indexes = self._lines.setdefault(fact_id, [])
        if not indexes or indexes[-1] != index:
            indexes.append(index)

    def __bool__(self):
        return bool(self._lines or self._wholelog)

    def __contains__(self, fact_id):
        return fact_id in self._lines or fact_id in self._wholelog

    def fact_ids(self):
        return set(self._lines) | self._wholelog

    def lines_of(self, fact_id):
        return self._lines.get(fact_id, [])

    def payload(self, line_nos):
        """[{id, line_indexes, line_nos, wholelog}] by fact id. `line_nos[index]`
        is the log page line number of an analyzed line."""
        return [
            {
                'id': fact_id,
                'line_indexes': list(self._lines.get(fact_id, [])),
                'line_nos': [line_nos[index] for index in self._lines.get(fact_id, [])],
                'wholelog': fact_id in self._wholelog,
            }
            for fact_id in sorted(self.fact_ids())
        ]

    def facts_by_line(self):
        """``{analyzed-line index: [fact id]}``, fact ids in ascending order."""
        by_line = {}
        for fact_id in sorted(self._lines):
            for index in self._lines[fact_id]:
                by_line.setdefault(index, []).append(fact_id)
        return by_line


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def fact_rows(items):
    """[(fact_id, line_index, line_no)] of a payload's `facts` (see
    FactIndex.payload): one per line a fact was found on, and (fact_id, None,
    None) for a fact about the whole log. A fact can be both. The rows of the
    UploadedLogFact table; malformed items are skipped, repeats dropped."""
    rows = []
    seen = set()
    for item in items or ():
        if not isinstance(item, dict) or not _is_int(item.get('id')):
            continue
        fact_id = item['id']
        line_nos = item.get('line_nos')
        line_nos = line_nos if isinstance(line_nos, list) else []
        line_indexes = item.get('line_indexes')
        for position, index in enumerate(line_indexes if isinstance(line_indexes, list) else ()):
            if not _is_int(index) or index < 0 or (fact_id, index) in seen:
                continue
            seen.add((fact_id, index))
            line_no = line_nos[position] if position < len(line_nos) else None
            rows.append((fact_id, index, line_no if _is_int(line_no) and line_no >= 0 else None))
        if item.get('wholelog') and (fact_id, None) not in seen:
            seen.add((fact_id, None))
            rows.append((fact_id, None, None))
    return rows
