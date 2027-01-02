"""Running work off the request thread.

Every background job runs in a daemon thread that closes its database
connections when done (each thread gets its own; leaving them open would leak
one per job) and logs anything that escapes the job instead of losing it.

Daemon threads die with their process, and gunicorn restarts its workers
regularly (max_requests), so an exiting worker first calls wait_for_running().
"""
import logging
import threading
import time

from django.db import connections

logger = logging.getLogger(__name__)

# The threads an exiting process waits for.
_running: set = set()
_running_lock = threading.Lock()


def start(target, *args, name: str, wait_on_exit: bool = True) -> threading.Thread:
    """Run ``target(*args)`` in a new daemon thread called `name`; returns at once.

    `wait_on_exit` False: an exiting worker does not wait for the job. For
    long-running loops whose work is stored and resumed elsewhere."""

    def run():
        try:
            target(*args)
        except Exception:
            logger.exception('Background job %s failed', name)
        finally:
            try:
                connections.close_all()
            finally:
                with _running_lock:
                    _running.discard(thread)

    thread = threading.Thread(target=run, name=name, daemon=True)
    if wait_on_exit:
        with _running_lock:
            _running.add(thread)
    try:
        thread.start()
    except BaseException:
        with _running_lock:
            _running.discard(thread)
        raise
    return thread


def wait_for_running(timeout: float) -> bool:
    """Wait up to `timeout` seconds in all for the running jobs, including ones
    started meanwhile. Returns whether all of them finished."""
    deadline = time.monotonic() + timeout
    while True:
        with _running_lock:
            threads = list(_running)
        if not threads:
            return True
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            logger.warning('Gave up waiting for background jobs: %s', ', '.join(sorted(t.name for t in threads)))
            return False
        threads[0].join(remaining)
