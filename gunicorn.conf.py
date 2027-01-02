"""Gunicorn settings, read automatically from the working directory.

The command line (Procfile / railway.toml) still sets --bind and --timeout.

One sync worker serves every request one at a time, so a single user opening a
large log (several seconds of analysis) stalls everyone else's page loads.
Several processes let analyses run side by side; threads let the cheap
requests (listings, polling, static) through while a worker is busy.

Each worker holds its own copy of the compiled rule buckets, so raise or lower
WEB_CONCURRENCY to fit the plan's memory. Rule edits reach every worker through
SiteConfig.rules_version (see analyzer._get_cached_rule_buckets).

A worker's memory grows with the logs it analyzes, and Railway bills memory
around the clock, so workers restart after GUNICORN_MAX_REQUESTS requests (0:
never). The jitter keeps them from restarting together. The start command also
sets MALLOC_ARENA_MAX, which has to be there before the process starts: glibc
otherwise keeps many heaps for a threaded process, and frees them poorly.
"""

import os

workers = int(os.environ.get('WEB_CONCURRENCY', '2'))
threads = int(os.environ.get('GUNICORN_THREADS', '4'))
worker_class = 'gthread'
max_requests = int(os.environ.get('GUNICORN_MAX_REQUESTS', '1000'))
max_requests_jitter = int(os.environ.get('GUNICORN_MAX_REQUESTS_JITTER', '200'))

# Seconds an exiting worker waits for its background jobs. Has to stay below
# --timeout: an exiting worker no longer reports to the master, which kills it then.
BACKGROUND_JOBS_WAIT = 120


def worker_exit(server, worker):
    """Let background jobs (e.g. the analysis of a new upload) finish: gunicorn
    itself only waits for requests."""
    from fixlist import background

    background.wait_for_running(timeout=BACKGROUND_JOBS_WAIT)
