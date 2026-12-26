import unittest
import sys
import time
import threading
import ctypes
from unittest.mock import patch, MagicMock
from utils.single_instance import acquire_mutex, release_mutex, activate_existing

class TestSingleInstance(unittest.TestCase):
    def setUp(self):
        release_mutex()

    def tearDown(self):
        release_mutex()

    def test_acquire_and_release(self):
        test_mutex_name = "Local\\SentinelML_Test_Mutex_12345"
        ok = acquire_mutex(test_mutex_name)
        self.assertTrue(ok, "First mutex acquire should succeed")

        kernel32 = ctypes.windll.kernel32
        handle2 = kernel32.CreateMutexW(None, False, test_mutex_name)
        err = kernel32.GetLastError()
        # ERROR_ALREADY_EXISTS == 183
        self.assertEqual(err, 183, "Second mutex check should report ERROR_ALREADY_EXISTS")
        if handle2:
            kernel32.CloseHandle(handle2)

        release_mutex()

    def test_release_cleans_up(self):
        test_mutex_name = "Local\\SentinelML_Test_Mutex_67890"
        ok = acquire_mutex(test_mutex_name)
        self.assertTrue(ok)
        release_mutex()

        ok2 = acquire_mutex(test_mutex_name)
        self.assertTrue(ok2, "Re-acquiring after release should succeed")
        release_mutex()

    def test_access_denied_branch(self):
        """Mock ERROR_ACCESS_DENIED (5) to verify it returns False cleanly without crashing."""
        test_mutex_name = "Local\\SentinelML_Test_Mutex_AccessDenied"
        with patch("ctypes.windll.kernel32.GetLastError", return_value=5):
            with patch("ctypes.windll.kernel32.CreateMutexW", return_value=0):
                res = acquire_mutex(test_mutex_name)
                self.assertFalse(res, "ERROR_ACCESS_DENIED should return False as already running")

    def test_retry_acquisition_succeeds_on_release(self):
        """Verify retry logic waits and acquires mutex when earlier instance exits."""
        test_mutex_name = "Local\\SentinelML_Test_Mutex_RetrySuccess"
        # First acquire
        self.assertTrue(acquire_mutex(test_mutex_name))

        # Schedule release after 0.4 seconds
        def _deferred_release():
            time.sleep(0.4)
            release_mutex()

        t = threading.Thread(target=_deferred_release)
        t.start()

        # Try acquiring with 2.0s retry timeout
        acquired = acquire_mutex(test_mutex_name, retry_timeout_sec=2.0)
        t.join()
        self.assertTrue(acquired, "Should acquire mutex after previous instance releases it within timeout")
        release_mutex()

    def test_retry_acquisition_times_out(self):
        """Verify retry logic gives up and returns False if previous instance does not exit."""
        test_mutex_name = "Local\\SentinelML_Test_Mutex_RetryTimeout"
        self.assertTrue(acquire_mutex(test_mutex_name))

        # Try acquiring with 0.5s retry timeout while still holding
        start = time.time()
        acquired = acquire_mutex(test_mutex_name, retry_timeout_sec=0.5)
        elapsed = time.time() - start

        self.assertFalse(acquired, "Should time out and return False when mutex remains held")
        self.assertGreaterEqual(elapsed, 0.45, "Should wait approximately the specified timeout")
        release_mutex()

if __name__ == "__main__":
    unittest.main()
