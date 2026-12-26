"""Tests for the safe ransomware demo simulator and real ML evaluation."""

import json
import sys
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

import numpy as np

from ml.predictor import FEATURE_NAMES, MLPredictor
from scanner.scan_engine import ScanState
from tools.ransomware_demo_simulator import (
    SCENARIOS,
    build_feature_vector,
    build_simulated_incident_report,
    run_simulation,
)


class TestDemoSimulator(unittest.TestCase):
    def test_scenarios_match_19_feature_schema(self):
        self.assertEqual(set(SCENARIOS.keys()), {"benign", "suspicious", "ransomware"})
        for key in SCENARIOS:
            vec = build_feature_vector(key)
            self.assertEqual(vec.shape, (1, 19))
            self.assertTrue(np.isfinite(vec).all())
            self.assertEqual(len(SCENARIOS[key].features), len(FEATURE_NAMES))

    def test_real_model_separates_scenarios_without_hardcoding(self):
        benign = run_simulation("benign", step_delay_s=0.0)
        suspicious = run_simulation("suspicious", step_delay_s=0.0)
        ransomware = run_simulation("ransomware", step_delay_s=0.0)

        self.assertTrue(benign.ml_executed)
        self.assertTrue(suspicious.ml_executed)
        self.assertTrue(ransomware.ml_executed)

        self.assertEqual(benign.threat_level, "SAFE")
        self.assertEqual(benign.state, ScanState.SAFE)
        self.assertLess(benign.ml_probability, 0.5)

        self.assertEqual(suspicious.threat_level, "WARNING")
        self.assertEqual(suspicious.state, ScanState.THREAT_DETECTED)
        self.assertGreaterEqual(suspicious.ml_probability, 0.5)
        self.assertLess(suspicious.ml_probability, 0.9)

        self.assertEqual(ransomware.threat_level, "CRITICAL")
        self.assertEqual(ransomware.state, ScanState.THREAT_DETECTED)
        self.assertGreaterEqual(ransomware.ml_probability, 0.9)

        # Ensure probabilities are strictly monotonic across scenarios
        self.assertLess(benign.ml_probability, suspicious.ml_probability)
        self.assertLess(suspicious.ml_probability, ransomware.ml_probability)

    def test_simulation_cancellation_never_returns_safe(self):
        ev = threading.Event()
        ev.set()
        res = run_simulation("benign", cancel_event=ev, step_delay_s=0.1)
        self.assertEqual(res.state, ScanState.CANCELLED)
        self.assertEqual(res.threat_level, "CANCELLED")
        self.assertFalse(res.was_successful())
        self.assertNotEqual(res.threat_level, "SAFE")

    def test_missing_model_fails_safe_in_simulation(self):
        with patch.object(MLPredictor, "load_model", return_value=False):
            res = run_simulation("benign", step_delay_s=0.0)
            self.assertEqual(res.threat_level, "ANALYSIS_ERROR")
            self.assertEqual(res.state, ScanState.SCAN_INCOMPLETE)
            self.assertFalse(res.was_successful())

    def test_simulated_incident_report_structure(self):
        res = run_simulation("ransomware", step_delay_s=0.0)
        rep = build_simulated_incident_report(res)
        self.assertEqual(rep["report_type"], "SIMULATED_INCIDENT_REPORT")
        self.assertEqual(rep["verdict"], "CRITICAL")
        self.assertEqual(rep["alert_isolation"], "alerts_demo.json")
        self.assertEqual(len(rep["features"]), 19)
        json.dumps(rep)  # Must be JSON-serializable


if __name__ == "__main__":
    unittest.main()
