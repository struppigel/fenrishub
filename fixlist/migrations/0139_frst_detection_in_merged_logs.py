"""Detect both halves of a merged FRST&Addition log in either order.

Addition now goes first in a merge by default, so an FRST header can sit in the
middle of a log. The German and Dutch FRST rules looked only at the start of the
log (0063: their Addition headers contain the FRST one). Matching at the start
of any line keeps those apart and finds the header anywhere.

A hand-made German rule without the anchor worked around this, but typed German
Addition logs as FRST&Addition: disabled, once the built-in rule covers it. The
hand-made Russian Addition rule gets the whole log as its scope.

Only rows that still have the known pattern are touched. Stored log types are
not changed here: run `redetect_log_types --rebuild-stats`.
"""

from django.db import migrations

GERMAN_UNANCHORED = 'Untersuchungsergebnis von Farbar Recovery Scan Tool'
GERMAN_START = '^' + GERMAN_UNANCHORED
GERMAN_LINE = '(?m)^' + GERMAN_UNANCHORED
DUTCH_LINE = '(?im)^Scanresultaten van Farbar Recovery Scan Tool'
RUSSIAN_ADDITION = 'Результаты дополнительного сканирования Farbar Recovery Scan Tool'
DISABLED_NOTE = 'Disabled by migration 0139: the built-in German rule finds the header in merged logs too.'


def forwards(apps, schema_editor):
    LogTypeDetectionRule = apps.get_model('fixlist', 'LogTypeDetectionRule')

    def widen(log_type, old_pattern, new_pattern):
        # save(), not update(): the compiled-rule cache is keyed by updated_at.
        for rule in LogTypeDetectionRule.objects.filter(log_type=log_type, pattern=old_pattern, scope='start'):
            rule.pattern = new_pattern
            rule.scope = 'full'
            rule.save(update_fields=['pattern', 'scope', 'updated_at'])

    widen('FRST', GERMAN_START, GERMAN_LINE)
    widen('FRST', DUTCH_LINE, DUTCH_LINE)
    widen('Addition', RUSSIAN_ADDITION, RUSSIAN_ADDITION)

    if not LogTypeDetectionRule.objects.filter(
        log_type='FRST', pattern=GERMAN_LINE, scope='full', is_enabled=True,
    ).exists():
        return
    for rule in LogTypeDetectionRule.objects.filter(log_type='FRST', pattern=GERMAN_UNANCHORED, is_enabled=True):
        rule.is_enabled = False
        rule.notes = f'{rule.notes}\n{DISABLED_NOTE}'.strip()
        rule.save(update_fields=['is_enabled', 'notes', 'updated_at'])


class Migration(migrations.Migration):

    dependencies = [
        ('fixlist', '0138_userprofile_merge_first_log_type'),
    ]

    operations = [
        migrations.RunPython(forwards, migrations.RunPython.noop),
    ]
