from django.db import migrations

BATCH_SIZE = 200


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def fact_rows(items):
    """Frozen copy of fact_index.fact_rows as of this migration."""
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


def build_fact_rows(apps, schema_editor):
    """Write the fact rows of every stored analysis from its payload's `facts`
    (stale analyses too: readers check freshness). Facts deleted since are left
    out. Each batch commits by itself and existing rows are kept, so a run that
    stopped part way can simply run again."""
    Analysis = apps.get_model('fixlist', 'UploadedLogAnalysis')
    Row = apps.get_model('fixlist', 'UploadedLogFact')
    Fact = apps.get_model('fixlist', 'Fact')

    existing = set(Fact.objects.values_list('pk', flat=True))
    if not existing:
        return
    pks = list(
        Analysis.objects.filter(payload__has_key='facts').order_by('pk').values_list('pk', flat=True)
    )
    for start in range(0, len(pks), BATCH_SIZE):
        batch = Analysis.objects.filter(pk__in=pks[start:start + BATCH_SIZE]).values_list('pk', 'payload__facts')
        rows = [
            Row(analysis_id=pk, fact_id=fact_id, line_index=line_index, line_no=line_no)
            for pk, items in batch
            for fact_id, line_index, line_no in fact_rows(items if isinstance(items, list) else [])
            if fact_id in existing
        ]
        if rows:  # bulk_create commits the batch atomically by itself
            Row.objects.bulk_create(rows, batch_size=1000, ignore_conflicts=True)


class Migration(migrations.Migration):
    """Separate from 0131: PostgreSQL cannot add 0131's indexes and write the
    rows in one transaction. Not atomic, so batches commit as they go."""

    atomic = False

    dependencies = [
        ('fixlist', '0131_uploaded_log_facts'),
    ]

    operations = [
        migrations.RunPython(build_fact_rows, migrations.RunPython.noop),
    ]
