import unittest
import threading
import tempfile
import os
from pathlib import Path
from unittest.mock import patch, MagicMock

from scanner.scan_engine import ScanEngine, ScanType, ScanState, ScanResult
from scanner.live_scanner import LiveScanner
import config

class TestScanThreadingAndFailSafe(unittest.TestCase):
    def test_cancel_event_cancels_scan(self):
        engine = ScanEngine()
        cancel_ev = threading.Event()
        cancel_ev.set()  # Cancel immediately

        result = engine.scan(ScanType.QUICK, cancel_event=cancel_ev)
        self.assertEqual(result.state, ScanState.CANCELLED)
        self.assertEqual(result.threat_level, "CANCELLED")
        self.assertFalse(result.was_successful())
        self.assertNotEqual(result.threat_level, "SAFE")

    def test_worker_exception_becomes_analysis_error(self):
        engine = ScanEngine()
        with patch.object(engine, '_scan_filesystem', side_effect=RuntimeError("Simulated scan crash")):
            result = engine.scan(ScanType.QUICK)
            self.assertEqual(result.state, ScanState.ANALYSIS_ERROR)
            self.assertEqual(result.threat_level, "ANALYSIS_ERROR")
            self.assertFalse(result.was_successful())
            self.assertNotEqual(result.threat_level, "SAFE")

    def test_visibility_metadata_structure(self):
        scanner = LiveScanner()
        vis = scanner.get_visibility()
        self.assertIn("is_admin", vis)
        self.assertIn("inspected", vis)
        self.assertIn("denied", vis)
        self.assertIn("total", vis)
        self.assertIn("denied_ratio", vis)
        self.assertIsInstance(vis["is_admin"], bool)
        self.assertIsInstance(vis["inspected"], int)
        self.assertIsInstance(vis["denied"], int)
        self.assertIsInstance(vis["denied_ratio"], float)

    def test_first_run_silent_config_creation(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            test_config_path = Path(tmpdir) / "config" / ".sentinelml_v2.json"
            with patch("config.get_config_path", return_value=test_config_path):
                self.assertFalse(test_config_path.exists())
                loaded = config.load()
                self.assertTrue(test_config_path.exists(), "Default config should be silently created on first run")
                self.assertIn("setup_done", loaded)
                self.assertIn("permissions", loaded)
                self.assertIn("theme", loaded)

if __name__ == "__main__":
    unittest.main()
