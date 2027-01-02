"""Background jobs and the wait of an exiting worker for them."""
import threading
from unittest import mock

from django.test import SimpleTestCase

from fixlist import background


class WaitForRunningTests(SimpleTestCase):
    def setUp(self):
        self.release = threading.Event()
        # Only this test's jobs; also closes no connection the tests use.
        for patcher in (
            mock.patch.object(background, '_running', set()),
            mock.patch.object(background.connections, 'close_all'),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def start(self, target, *args, **kwargs):
        thread = background.start(target, *args, name='test-job', **kwargs)
        # Runs before the patches are undone.
        self.addCleanup(thread.join, 5)
        self.addCleanup(self.release.set)
        return thread

    def test_nothing_running(self):
        self.assertTrue(background.wait_for_running(timeout=0))

    def test_waits_for_a_running_job(self):
        done = []

        def job():
            self.release.wait(5)
            done.append(True)

        self.start(job)
        threading.Timer(0.05, self.release.set).start()
        self.assertTrue(background.wait_for_running(timeout=5))
        self.assertEqual(done, [True])

    def test_waits_for_a_job_started_by_a_job(self):
        done = []

        def second():
            self.release.wait(5)
            done.append(True)

        self.start(lambda: self.start(second))
        threading.Timer(0.05, self.release.set).start()
        self.assertTrue(background.wait_for_running(timeout=5))
        self.assertEqual(done, [True])

    def test_gives_up_at_the_deadline(self):
        self.start(self.release.wait, 5)
        with self.assertLogs('fixlist.background', 'WARNING') as logs:
            self.assertFalse(background.wait_for_running(timeout=0.05))
        self.assertIn('test-job', logs.output[0])

    def test_does_not_wait_for_a_job_that_opted_out(self):
        thread = self.start(self.release.wait, 5, wait_on_exit=False)
        self.assertTrue(background.wait_for_running(timeout=0))
        self.assertTrue(thread.is_alive())

    def test_forgets_a_failed_job(self):
        def fail():
            raise ValueError('boom')

        with self.assertLogs('fixlist.background', 'ERROR'):
            self.start(fail).join(5)
        self.assertEqual(background._running, set())

    def test_forgets_a_job_that_could_not_start(self):
        with mock.patch.object(threading.Thread, 'start', side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                background.start(print, name='test-job')
        self.assertEqual(background._running, set())
