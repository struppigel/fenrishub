from django.core.management.base import BaseCommand
from django.db import transaction

from fixlist.management.commands.reanalyze_logs import lower_process_priority
from fixlist.models import UploadedLogAnalysis, UploadedLogFact, UploadedLogRuleHit
from fixlist.tagging import tag_summary_of

BATCH_SIZE = 200
PROGRESS_EVERY = 500


class Command(BaseCommand):
    help = (
        'Rewrites what is derived from each cached analysis payload: its tag_summary, '
        'fact rows (UploadedLogFact) and rule hits (UploadedLogRuleHit), deleting stale rows. '
        'Run it once after deploying migrations that change these: the backfill misses '
        'analyses the previous release wrote or rewrote while it ran. Also started from '
        'the admin (Uploaded logs > Rebuild analysis rows). Runs at low priority.'
    )

    def handle(self, *args, **opts):
        lower_process_priority()
        done = summaries = 0
        analyses = UploadedLogAnalysis.objects.only('pk', 'payload', 'tag_summary', 'updated_at').order_by('pk')
        for analysis in analyses.iterator(chunk_size=BATCH_SIZE):
            summary = tag_summary_of(analysis.payload)
            with transaction.atomic():
                # Locked, and skipped when saved since it was read: save()
                # wrote this release's rows from the newer payload itself.
                current = UploadedLogAnalysis.objects.select_for_update().filter(pk=analysis.pk).values_list(
                    'updated_at', flat=True,
                ).first()
                if current != analysis.updated_at:
                    continue
                if summary != analysis.tag_summary:
                    # As save() would derive it; the payload is not written again.
                    UploadedLogAnalysis.objects.filter(pk=analysis.pk).update(tag_summary=summary)
                    analysis.tag_summary = summary
                    summaries += 1
                UploadedLogFact.replace_for(analysis)
                UploadedLogRuleHit.replace_for(analysis)
            done += 1
            if done % PROGRESS_EVERY == 0:
                # Started from the admin, this lands in the server log.
                self.stdout.write(f'rebuild_analysis_rows: {done} cached analyses done')
        self.stdout.write(self.style.SUCCESS(
            f'Rebuilt the fact rows and rule hits of {done} cached analyses ({summaries} summaries rewritten).'
        ))
