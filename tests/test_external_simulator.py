"""Tests for Phase 7D standalone external simulator and telemetry isolation."""

import json
import subprocess
import sys
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import demo_data
from alerts.alert_manager import AlertManager, get_alert_manager
from demo.fake_ransomware import SCENARIOS, build_payload, clear_telemetry, write_telemetry
from scanner.external_telemetry import clear_external_telemetry, read_active_external_telemetry
from scanner.scan_engine import ScanEngine, ScanState, ScanType
from utils.paths import get_alerts_dir, get_external_telemetry_path


class TestExternalSimulator(unittest.TestCase):
    def setUp(self):
        demo_data.disable_demo_mode()
        clear_external_telemetry()

    def tearDown(self):
        demo_data.disable_demo_mode()
        clear_external_telemetry()

    def test_normal_mode_rejects_external_telemetry(self):
        """Normal mode must never accept or evaluate synthetic telemetry."""
        path = get_external_telemetry_path()
        write_telemetry(build_payload("ransomware", "2026-12-26T07:00:00", ttl_seconds=10.0), path)
        demo_data.disable_demo_mode()
        with patch.object(sys, "argv", ["app.py"]):
            eng = ScanEngine()
            # Avoid full slow live walk by short-circuiting live phases while exercising external gate
            with patch.object(eng, "_scan_filesystem", return_value=True), \
                 patch.object(eng, "_scan_processes", return_value=False):
                res = eng.scan(ScanType.QUICK)
            self.assertFalse(res.simulated)
            self.assertNotEqual(res.threat_level, "SAFE")

    def test_benign_and_ransomware_scenarios_through_real_ml(self):
        path = get_external_telemetry_path()
        demo_data.enable_demo_mode()

        # Benign scenario -> real ML -> SAFE
        write_telemetry(build_payload("benign", "2026-12-26T07:00:00", ttl_seconds=10.0), path)
        res_b = ScanEngine().scan(ScanType.QUICK)
        self.assertTrue(res_b.simulated)
        self.assertEqual(res_b.state, ScanState.SAFE)
        self.assertEqual(res_b.threat_level, "SAFE")
        self.assertLess(res_b.ml_probability, 0.5)

        # Suspicious scenario -> real ML -> WARNING
        write_telemetry(build_payload("suspicious", "2026-12-26T07:00:00", ttl_seconds=10.0), path)
        res_s = ScanEngine().scan(ScanType.QUICK)
        self.assertTrue(res_s.simulated)
        self.assertEqual(res_s.state, ScanState.THREAT_DETECTED)
        self.assertEqual(res_s.threat_level, "WARNING")
        self.assertGreaterEqual(res_s.ml_probability, 0.5)
        self.assertLess(res_s.ml_probability, 0.9)

        # Ransomware scenario -> real ML -> CRITICAL
        write_telemetry(build_payload("ransomware", "2026-12-26T07:00:00", ttl_seconds=10.0), path)
        res_r = ScanEngine().scan(ScanType.QUICK)
        self.assertTrue(res_r.simulated)
        self.assertEqual(res_r.state, ScanState.THREAT_DETECTED)
        self.assertEqual(res_r.threat_level, "CRITICAL")
        self.assertGreaterEqual(res_r.ml_probability, 0.9)

    def test_stale_or_dead_pid_telemetry_auto_clears(self):
        path = get_external_telemetry_path()
        # Expired TTL
        expired = build_payload("ransomware", "2026-12-26T07:00:00", ttl_seconds=-1.0)
        write_telemetry(expired, path)
        self.assertTrue(path.exists())
        self.assertIsNone(read_active_external_telemetry())
        self.assertFalse(path.exists())

        # Non-existent PID
        dead = build_payload("ransomware", "2026-12-26T07:00:00", ttl_seconds=30.0)
        dead["pid"] = 99999999
        write_telemetry(dead, path)
        self.assertTrue(path.exists())
        self.assertIsNone(read_active_external_telemetry())
        self.assertFalse(path.exists())

    def test_standalone_subprocess_lifecycle_and_stop_cleanup(self):
        path = get_external_telemetry_path()
        proc = subprocess.Popen(
            [sys.executable, "demo/fake_ransomware.py", "--scenario", "ransomware", "--duration", "3", "--interval", "0.2"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            deadline = time.time() + 5.0
            while not path.exists() and time.time() < deadline:
                time.sleep(0.1)
            self.assertTrue(path.exists(), "External simulator did not publish telemetry")
            payload = read_active_external_telemetry()
            self.assertIsNotNone(payload)
            self.assertEqual(payload["scenario"], "ransomware")
        finally:
            proc.wait(timeout=10.0)

        # Should auto-clear when --duration ends cleanly
        self.assertEqual(proc.returncode, 0)
        self.assertFalse(path.exists(), "External telemetry was not cleared on exit")

    def test_simulated_alerts_isolated_in_normal_mode(self):
        real_alerts = get_alerts_dir() / "alerts.json"
        if not real_alerts.exists():
            real_alerts.write_text("[]", encoding="utf-8")
        before_bytes = real_alerts.read_bytes()

        with patch.object(sys, "argv", ["app.py"]):
            sim_mgr = get_alert_manager(simulated=True)
            self.assertEqual(sim_mgr._alerts_file.name, "alerts_demo.json")
            sim_mgr.add_alert(
                severity="CRITICAL",
                category="scanner",
                title="[SIMULATED] Test",
                message="Isolated external simulation alert",
                source="External Simulator",
                metadata={"simulated": True},
            )
            self.assertEqual(before_bytes, real_alerts.read_bytes())


if __name__ == "__main__":
    unittest.main()
