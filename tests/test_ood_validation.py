"""Tests for Phase 6D out-of-distribution (OOD) validation layer."""

import unittest
from pathlib import Path
from unittest.mock import patch

import numpy as np

from ml.predictor import MLPredictor
from scanner.scan_engine import ScanEngine, ScanState, ScanType
from tools.ransomware_demo_simulator import build_feature_vector


class TestOODValidation(unittest.TestCase):
    def setUp(self):
        self.predictor = MLPredictor()
        self.assertTrue(self.predictor.load_model())

    def test_in_distribution_scenarios_not_flagged_as_ood(self):
        for key in ("benign", "suspicious", "ransomware"):
            vec = build_feature_vector(key)
            res = self.predictor.predict_with_validation(vec)
            self.assertIsNotNone(res)
            self.assertFalse(res["distribution"]["is_ood"], f"{key} unexpectedly flagged as OOD")

    def test_live_windows_shift_triggers_ood_preserving_score(self):
        # Representative live Windows 11 clean host vector from Stage 1
        live_vec = np.array([[
            350.0, 0.0, 4.79, 5.89, 0.0, 2.0, 161.0, 4.0, 230.0, 66.0,
            174608.0, 77.0, 14.0, 3.0, 7.0, 15.0, 3.0, 3.0, 0.0,
        ]], dtype=np.float64)
        res = self.predictor.predict_with_validation(live_vec)
        self.assertIsNotNone(res)
        self.assertTrue(res["distribution"]["is_ood"])
        self.assertGreater(res["distribution"]["max_abs_z"], 100.0)
        # Raw probability preserved cleanly without tampering
        self.assertGreaterEqual(res["probability"], 0.0)
        self.assertLessEqual(res["probability"], 1.0)

    def test_scan_engine_flags_ood_never_safe_or_confirmed_threat(self):
        live_vec = np.array([[
            350.0, 0.0, 4.79, 5.89, 0.0, 2.0, 161.0, 4.0, 230.0, 66.0,
            174608.0, 77.0, 14.0, 3.0, 7.0, 15.0, 3.0, 3.0, 0.0,
        ]], dtype=np.float64)
        eng = ScanEngine()
        with patch.object(eng, "_scan_filesystem", return_value=True):
            with patch.object(eng._process_scanner, "scan_system", return_value=live_vec):
                result = eng.scan(ScanType.CUSTOM, custom_paths=[Path("models")])
                self.assertEqual(result.state, ScanState.OUT_OF_DISTRIBUTION)
                self.assertEqual(result.threat_level, "UNRELIABLE_OOD")
                self.assertTrue(result.ood_detected)
                self.assertTrue(result.ml_executed)
                self.assertFalse(result.was_successful())
                self.assertGreater(result.ml_probability, 0.0)


if __name__ == "__main__":
    unittest.main()
