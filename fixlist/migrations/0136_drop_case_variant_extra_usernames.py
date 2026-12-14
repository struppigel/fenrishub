"""Forum usernames are case-insensitive (fixlist/forum_names.py): drop the
other usernames of a case that only differ in case, before 0137 makes them
unique ignoring case."""

from django.db import migrations
from django.db.models.functions import Lower, Trim


def drop_case_variant_extra_usernames(apps, schema_editor):
    """Delete other usernames of a case that equal its main name or an earlier
    other name ignoring case (the first one entered is kept). Lowered by the
    database, like 0137's unique constraint: Python's lower() differs for some
    letters, and a pair it keeps would fail that constraint."""
    InfectionCaseUsername = apps.get_model('fixlist', 'InfectionCaseUsername')
    seen = {}
    doomed = []
    rows = (
        InfectionCaseUsername.objects.order_by('case_id', 'id')
        .annotate(key=Lower('username'), main_key=Lower(Trim('case__username')))
        .values_list('pk', 'case_id', 'key', 'main_key')
    )
    for pk, case_id, key, main_key in rows.iterator(chunk_size=2000):
        keys = seen.setdefault(case_id, {main_key})
        if key in keys:
            doomed.append(pk)
        else:
            keys.add(key)
    for start in range(0, len(doomed), 500):
        InfectionCaseUsername.objects.filter(pk__in=doomed[start:start + 500]).delete()


class Migration(migrations.Migration):

    dependencies = [
        ('fixlist', '0135_tag_summary_log_type'),
    ]

    operations = [
        migrations.RunPython(drop_case_variant_extra_usernames, migrations.RunPython.noop),
    ]
