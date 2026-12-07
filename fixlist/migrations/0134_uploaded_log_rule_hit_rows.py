from django.db import migrations

BATCH_SIZE = 200


def payload_rule_ids(payload):
    """Frozen copy of tagging.payload_rule_ids as of this migration."""
    rule_ids = set(payload.get('wholelog_rule_ids') or [])
    for line in payload.get('lines') or []:
        rule_ids.update(line.get('rule_ids') or [])
    for warning in payload.get('warnings') or []:
        rule_ids.update(warning.get('rule_ids') or [])
    return rule_ids


def build_rule_hits(apps, schema_editor):
    """Write the rule hits of every stored analysis from its `tag_summary`
    (stale analyses too: readers check freshness), from the payload where no
    summary was stored. Rules deleted since are left out. Each batch commits
    by itself and existing rows are kept, so a run that stopped part way can
    simply run again."""
    Analysis = apps.get_model('fixlist', 'UploadedLogAnalysis')
    Hit = apps.get_model('fixlist', 'UploadedLogRuleHit')
    Rule = apps.get_model('fixlist', 'ClassificationRule')

    existing = set(Rule.objects.values_list('pk', flat=True))
    if not existing:
        return
    pks = list(Analysis.objects.order_by('pk').values_list('pk', flat=True))
    for start in range(0, len(pks), BATCH_SIZE):
        batch = list(Analysis.objects.filter(pk__in=pks[start:start + BATCH_SIZE]).values_list('pk', 'tag_summary'))
        unsummarized = [pk for pk, summary in batch if not isinstance(summary, dict)]
        payloads = dict(Analysis.objects.filter(pk__in=unsummarized).values_list('pk', 'payload')) if unsummarized else {}
        rows = []
        for pk, summary in batch:
            if isinstance(summary, dict):
                rule_ids = summary.get('rule_ids') or ()
            else:
                payload = payloads.get(pk)
                rule_ids = payload_rule_ids(payload) if isinstance(payload, dict) else ()
            rows.extend(
                Hit(analysis_id=pk, rule_id=rule_id)
                for rule_id in sorted({rule_id for rule_id in rule_ids if rule_id in existing})
            )
        if rows:  # bulk_create commits the batch atomically by itself
            Hit.objects.bulk_create(rows, batch_size=1000, ignore_conflicts=True)


class Migration(migrations.Migration):
    """Separate from 0133: PostgreSQL cannot add 0133's indexes and write the
    rows in one transaction. Not atomic, so batches commit as they go."""

    atomic = False

    dependencies = [
        ('fixlist', '0133_uploaded_log_rule_hits'),
    ]

    operations = [
        migrations.RunPython(build_rule_hits, migrations.RunPython.noop),
    ]
