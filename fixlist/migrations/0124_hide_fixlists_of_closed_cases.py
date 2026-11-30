"""Hide from guests the fixlists of real cases that were closed before closing
started to do that (see InfectionCase.hide_fixlists_of_closed). A fixlist that
is also part of an open, live, real case stays public. Not reversed: which
fixlists were public before is not recorded."""

from django.db import migrations


def hide_fixlists_of_closed_cases(apps, schema_editor):
    Fixlist = apps.get_model('fixlist', 'Fixlist')
    still_needed = Fixlist.objects.filter(
        infection_case_links__case__status='open',
        infection_case_links__case__is_training=False,
        infection_case_links__case__deleted_at__isnull=True,
    ).values('pk')
    pks = list(
        Fixlist.objects.filter(
            is_public=True,
            infection_case_links__case__status='closed',
            infection_case_links__case__is_training=False,
            infection_case_links__case__deleted_at__isnull=True,
        )
        .exclude(pk__in=still_needed)
        .values_list('pk', flat=True)
        .distinct()
    )
    if pks:
        Fixlist.objects.filter(pk__in=pks).update(is_public=False)


class Migration(migrations.Migration):

    dependencies = [
        ('fixlist', '0123_rulecondition_tag'),
    ]

    operations = [
        migrations.RunPython(hide_fixlists_of_closed_cases, migrations.RunPython.noop),
    ]
