from django.db import migrations

BATCH_SIZE = 200


def add_log_types(apps, schema_editor):
    """Add the payload's `log_type` to every stored `tag_summary` without one,
    as tagging.tag_summary_of now writes it: the SQL freshness test reads it
    there (tagging.fresh_analyses_any_key) and falls back to the payload, which
    the database must decompress, for a summary without it. Rows without a
    summary are left alone: readers fall back to the payload. Each batch commits by itself and done rows
    are skipped, so a run that stopped part way can simply run again."""
    Analysis = apps.get_model('fixlist', 'UploadedLogAnalysis')

    pks = list(
        Analysis.objects.filter(tag_summary__isnull=False).exclude(tag_summary__has_key='log_type')
        .order_by('pk').values_list('pk', flat=True)
    )
    for start in range(0, len(pks), BATCH_SIZE):
        rows = []
        batch = Analysis.objects.filter(pk__in=pks[start:start + BATCH_SIZE]).values_list(
            'pk', 'tag_summary', 'payload__log_type',
        )
        for pk, summary, log_type in batch:
            if isinstance(summary, dict):
                rows.append(Analysis(pk=pk, tag_summary={**summary, 'log_type': log_type}))
        if rows:  # one UPDATE per batch, committed by itself
            Analysis.objects.bulk_update(rows, ['tag_summary'])


class Migration(migrations.Migration):
    """Not atomic, so batches commit as they go."""

    atomic = False

    dependencies = [
        ('fixlist', '0134_uploaded_log_rule_hit_rows'),
    ]

    operations = [
        migrations.RunPython(add_log_types, migrations.RunPython.noop),
    ]
