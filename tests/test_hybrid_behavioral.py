"""Unit tests for Task 2 & Task 3: Independent Hybrid Behavioural Assessor & Dual Results."""

import time
import unittest
from pathlib import Path
from unittest.mock import patch

import numpy as np

from scanner.behavioral_assessor import (
    BEHAVIORAL_VERDICT_HIGH_RISK,
    BEHAVIORAL_VERDICT_INCONCLUSIVE,
    BEHAVIORAL_VERDICT_NONE,
    BEHAVIORAL_VERDICT_SUSPICIOUS,
    assess_live_behavior,
)
from scanner.scan_engine import ScanEngine, ScanState, ScanType


class TestHybridBehavioralDetection(unittest.TestCase):
    def _clean_inputs(self):
        now = time.time()
        return dict(
            scan_type="quick",
            filesystem_completed=True,
            process_completed=True,
            files_inspected=25000,
            processes_analyzed=360,
            fs_errors=0,
            visibility={
                "is_admin": False,
                "inspected": 195,
                "denied": 165,
                "total": 360,
                "denied_ratio": 0.458,
            },
            fs_observations={
                "ransomware_ext_files": [
                    ("C:\\Users\\demo\\Documents\\OldTarget\\doc.encrypted", now - 86400 * 10),
                ],
                "ransom_note_files": [],
                "ordinary_script_exe_count": 420,
            },
            live_observations={
                "entropy_sampled": 200,
                "avg_entropy": 4.78,
                "max_entropy": 5.89,
                "high_entropy_count": 0,
                "network_connections": 185,
                "external_ips": 45,
                "defender_checked": 3,
                "defender_service_states": {
                    "SecurityHealthService": "running",
                    "WinDefend": "running",
                    "wscsvc": "running",
                },
                "defender_tampered": [],
                "verified_vss_commands": [],
                "non_defender_temp_procs": [],
            },
            feature_values={
                "total_processes": 360.0,
                "crypto_dll_count": 165.0,
                "file_handle_count": 170000.0,
                "suspicious_mutex_count": 19.0,
                "suspicious_thread_count": 4.0,
                "malfind_injection_count": 2.0,
                "unsigned_module_count": 5.0,
            },
            now_ts=now,
        )

    def test_ordinary_windows_proxies_do_not_trigger_ransomware_verdict(self):
        kwargs = self._clean_inputs()
        res = assess_live_behavior(**kwargs)
        self.assertEqual(res["verdict"], BEHAVIORAL_VERDICT_NONE)
        self.assertEqual(res["status_code"], "NO_INDICATORS")
        self.assertTrue(res["sufficient_evidence"])
        self.assertIn("not a guarantee", res["caveat"].lower())
        # Heuristic estimates explicitly separated
        h_names = {h["name"] for h in res["heuristic_estimates"]}
        self.assertIn("total_processes", h_names)
        self.assertIn("crypto_dll_count", h_names)
        self.assertIn("file_handle_count", h_names)

    def test_insufficient_or_blind_visibility_returns_inconclusive(self):
        kwargs = self._clean_inputs()
        kwargs["visibility"]["inspected"] = 5
        kwargs["visibility"]["denied"] = 355
        kwargs["visibility"]["denied_ratio"] = 0.986
        res = assess_live_behavior(**kwargs)
        self.assertEqual(res["verdict"], BEHAVIORAL_VERDICT_INCONCLUSIVE)
        self.assertEqual(res["status_code"], "INCONCLUSIVE")
        self.assertFalse(res["sufficient_evidence"])

        kwargs2 = self._clean_inputs()
        kwargs2["filesystem_completed"] = False
        kwargs2["files_inspected"] = 0
        res2 = assess_live_behavior(**kwargs2)
        self.assertEqual(res2["verdict"], BEHAVIORAL_VERDICT_INCONCLUSIVE)

    def test_verified_active_indicators_trigger_suspicious_or_high_risk(self):
        kwargs = self._clean_inputs()
        kwargs["live_observations"]["defender_tampered"] = ["WinDefend=stopped"]
        res_mod = assess_live_behavior(**kwargs)
        self.assertEqual(res_mod["verdict"], BEHAVIORAL_VERDICT_SUSPICIOUS)
        self.assertEqual(res_mod["status_code"], "SUSPICIOUS")

        kwargs["live_observations"]["verified_vss_commands"] = [
            {"pid": 9999, "name": "vssadmin.exe", "cmdline": "vssadmin.exe delete shadows /all /quiet"}
        ]
        res_high = assess_live_behavior(**kwargs)
        self.assertEqual(res_high["verdict"], BEHAVIORAL_VERDICT_HIGH_RISK)
        self.assertEqual(res_high["status_code"], "HIGH_RISK")

    def test_scan_engine_separates_ood_ml_and_behavioral_assessment(self):
        live_vec = np.array([[
            350.0, 0.0, 4.79, 5.89, 0.0, 2.0, 161.0, 4.0, 230.0, 66.0,
            174608.0, 77.0, 14.0, 3.0, 7.0, 15.0, 3.0, 3.0, 0.0,
        ]], dtype=np.float64)
        eng = ScanEngine()
        with patch.object(eng, "_scan_filesystem", return_value=True), \
             patch.object(eng._process_scanner, "scan_system", return_value=live_vec), \
             patch.object(eng._process_scanner, "get_verified_observations", return_value=self._clean_inputs()["live_observations"]):
            eng._process_scanner._visibility = self._clean_inputs()["visibility"]
            eng._filesystem_scanner._stats.files_inspected = 25000
            result = eng.scan(ScanType.CUSTOM, custom_paths=[Path("models")])
            # Because _scan_filesystem is mocked, populate files_inspected explicitly or test CUSTOM fallback:
            # Verify ML remains OOD while behavioural result & ML reliability are populated independently
            self.assertEqual(result.state, ScanState.OUT_OF_DISTRIBUTION)
            self.assertEqual(result.threat_level, "UNRELIABLE_OOD")
            self.assertEqual(result.ml_reliability, "UNRELIABLE_OOD")
            self.assertIn("verdict", result.behavioral_assessment)
            self.assertGreater(result.ml_probability, 0.0)

    def test_incomplete_or_missing_model_scan_cannot_produce_clean_behavioral_verdict(self):
        """Incomplete scans (e.g. missing ML model) must produce Inconclusive., never No suspicious indicators observed."""
        eng = ScanEngine()
        with patch.object(eng, "_scan_filesystem", return_value=True), \
             patch.object(eng._process_scanner, "scan_system", return_value=self._clean_live_vec()), \
             patch.object(eng._process_scanner, "get_verified_observations", return_value=self._clean_inputs()["live_observations"]), \
             patch("ml.predictor.MLPredictor.load_model", return_value=False):
            eng._process_scanner._visibility = self._clean_inputs()["visibility"]
            eng._filesystem_scanner._stats.files_inspected = 25000
            result = eng.scan(ScanType.QUICK)
            self.assertEqual(result.state, ScanState.SCAN_INCOMPLETE)
            self.assertEqual(result.threat_level, "ANALYSIS_ERROR")
            self.assertFalse(result.ml_executed)
            self.assertEqual(result.ml_reliability, "UNAVAILABLE")
            self.assertEqual(result.behavioral_assessment.get("verdict"), BEHAVIORAL_VERDICT_INCONCLUSIVE)
            self.assertNotEqual(result.behavioral_assessment.get("verdict"), BEHAVIORAL_VERDICT_NONE)
            self.assertIsNone(result.primary_risk_percent)
            self.assertIsNone(result.behavioral_assessment.get("behavioral_risk_percent"))
            self.assertEqual(result.primary_classification, "INCONCLUSIVE")

    def test_behavioural_risk_scoring_weights_and_workloads(self):
        # 1. Pure clean host (no dormant artifacts) -> 0% LOW RISK
        pure = self._clean_inputs()
        pure["fs_observations"]["ransomware_ext_files"] = []
        res_pure = assess_live_behavior(**pure)
        self.assertEqual(res_pure["behavioral_risk_percent"], 0)
        self.assertEqual(res_pure["risk_classification"], "LOW RISK")
        self.assertEqual(res_pure["risk_breakdown"], [])

        # 2. Normal host with dormant >24h artifacts -> 4% LOW RISK (not inflated by proxies)
        dormant = self._clean_inputs()
        res_dorm = assess_live_behavior(**dormant)
        self.assertEqual(res_dorm["behavioral_risk_percent"], 4)
        self.assertEqual(res_dorm["risk_classification"], "LOW RISK")

        # 3. Heavy browser + IDE + file copy workload (huge threads, handles, crypto DLLs, 3 localized high-entropy blobs)
        heavy = self._clean_inputs()
        heavy["fs_observations"]["ransomware_ext_files"] = []
        heavy["live_observations"]["high_entropy_count"] = 3
        heavy["feature_values"].update({
            "total_processes": 420.0,
            "crypto_dll_count": 210.0,
            "file_handle_count": 260000.0,
            "suspicious_mutex_count": 35.0,
            "suspicious_thread_count": 12.0,
            "unsigned_module_count": 15.0,
        })
        res_heavy = assess_live_behavior(**heavy)
        self.assertLess(res_heavy["behavioral_risk_percent"], 25)
        self.assertEqual(res_heavy["risk_classification"], "LOW RISK")

        # 4. Defender stopped -> >=25% SUSPICIOUS
        sus = self._clean_inputs()
        sus["fs_observations"]["ransomware_ext_files"] = []
        sus["live_observations"]["defender_tampered"] = ["WinDefend=stopped"]
        res_sus = assess_live_behavior(**sus)
        self.assertEqual(res_sus["behavioral_risk_percent"], 25)
        self.assertEqual(res_sus["risk_classification"], "SUSPICIOUS")

        # 5. Corroborated ransomware indicators (VSS + recent .encrypted + Defender) -> HIGH RISK <= 100
        high = self._clean_inputs()
        high["live_observations"]["defender_tampered"] = ["WinDefend=stopped"]
        high["live_observations"]["verified_vss_commands"] = [
            {"pid": 1234, "name": "vssadmin.exe", "cmdline": "vssadmin delete shadows /all /quiet"}
        ]
        high["fs_observations"]["ransomware_ext_files"] = [
            ("C:\\Users\\demo\\doc1.locked", time.time() - 60)
        ]
        res_high = assess_live_behavior(**high)
        self.assertGreaterEqual(res_high["behavioral_risk_percent"], 65)
        self.assertLessEqual(res_high["behavioral_risk_percent"], 100)
        self.assertEqual(res_high["risk_classification"], "HIGH RISK")
        self.assertTrue(any(b["category"] == "corroboration" for b in res_high["risk_breakdown"]))

    def test_insufficient_evidence_never_emits_risk_percent(self):
        blind = self._clean_inputs()
        blind["visibility"]["inspected"] = 5
        blind["visibility"]["denied"] = 355
        blind["visibility"]["denied_ratio"] = 0.986
        res = assess_live_behavior(**blind)
        self.assertFalse(res["risk_score_available"])
        self.assertIsNone(res["behavioral_risk_percent"])
        self.assertEqual(res["risk_classification"], "INCONCLUSIVE")

    def test_scan_engine_populates_primary_engine_provenance_for_ood(self):
        from scanner.filesystem_scanner import ScanStats as FSStats
        eng = ScanEngine()
        obs = self._clean_inputs()["live_observations"]
        fake_stats = FSStats(files_inspected=25000, directories_inspected=50, errors=0)
        with patch.object(eng._filesystem_scanner, "scan_paths", return_value=fake_stats), \
             patch.object(eng._process_scanner, "scan_system", return_value=self._clean_live_vec()), \
             patch.object(eng._process_scanner, "get_scan_stats", return_value={"processes_scanned": 360, "errors": 0}), \
             patch.object(eng._process_scanner, "get_verified_observations", return_value=obs):
            eng._process_scanner._visibility = self._clean_inputs()["visibility"]
            res = eng.scan(ScanType.QUICK)
            self.assertEqual(res.state, ScanState.OUT_OF_DISTRIBUTION)
            self.assertEqual(res.detection_engine, "Behavioural Risk Engine (Live)")
            self.assertEqual(res.primary_risk_label, "Behavioural Risk Score")
            self.assertIsNotNone(res.primary_risk_percent)
            self.assertLess(res.primary_risk_percent, 25.0)
            self.assertEqual(res.primary_classification, "LOW RISK")

    @staticmethod
    def _clean_live_vec():
        return np.array([[
            350.0, 0.0, 4.79, 5.89, 0.0, 2.0, 161.0, 4.0, 230.0, 66.0,
            174608.0, 77.0, 14.0, 3.0, 7.0, 15.0, 3.0, 3.0, 0.0,
        ]], dtype=np.float64)


if __name__ == "__main__":
    unittest.main()
