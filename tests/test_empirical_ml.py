"""Unit tests for the Empirical CIC-MalMem-2022 ML Classification module."""

from __future__ import annotations

import csv
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ml.empirical_predictor import (  # noqa: E402
    EmpiricalModelUnavailableError,
    EmpiricalPredictor,
    IGNORED_METADATA_COLUMNS,
    IncompatibleTelemetryError,
)


class TestEmpiricalML(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.predictor = EmpiricalPredictor()
        cls.demo_dir = ROOT / "demo_samples"
        cls.manifest = json.loads(
            (cls.demo_dir / "heldout_manifest.json").read_text(encoding="utf-8")
        )

    def test_predictor_is_ready(self) -> None:
        self.assertTrue(self.predictor.is_ready, msg=self.predictor.load_error)
        self.assertEqual(len(self.predictor.selected_features), 52)

    def test_heldout_csvs_contain_no_label_columns(self) -> None:
        expected_cols = self.predictor.selected_features
        for fname in (
            "malmem_benign_heldout.csv",
            "malmem_malware_heldout.csv",
            "malmem_mixed_heldout.csv",
        ):
            csv_path = self.demo_dir / fname
            self.assertTrue(csv_path.is_file(), f"Missing {csv_path}")
            with csv_path.open("r", encoding="utf-8", newline="") as f:
                reader = csv.DictReader(f)
                fieldnames = reader.fieldnames or []
                lower_cols = {c.lower() for c in fieldnames}
                self.assertEqual(
                    lower_cols.intersection(IGNORED_METADATA_COLUMNS),
                    set(),
                    f"Label column leaked into {fname}",
                )
                self.assertEqual(fieldnames, expected_cols)

    def test_benign_and_ransomware_heldout_predictions_match_manifest(self) -> None:
        benign_res = self.predictor.predict_csv(
            self.demo_dir / "malmem_benign_heldout.csv"
        )
        self.assertEqual(benign_res["status"], "OK")
        self.assertEqual(benign_res["row_count"], 25)
        self.assertEqual(benign_res["benign_rows"], 25)
        self.assertEqual(benign_res["ransomware_rows"], 0)
        self.assertEqual(benign_res["batch_summary"], "BENIGN TELEMETRY")
        self.assertLess(benign_res["mean_probability"], 0.05)

        ben_manifest = self.manifest["malmem_benign_heldout.csv"]
        for pred_row, truth in zip(benign_res["rows"], ben_manifest):
            expected_pred = "RANSOMWARE" if truth["true_label"] == 1 else "BENIGN"
            self.assertEqual(pred_row["prediction"], expected_pred)

        ransom_res = self.predictor.predict_csv(
            self.demo_dir / "malmem_malware_heldout.csv"
        )
        self.assertEqual(ransom_res["status"], "OK")
        self.assertEqual(ransom_res["row_count"], 25)
        self.assertEqual(ransom_res["ransomware_rows"], 25)
        self.assertEqual(ransom_res["benign_rows"], 0)
        self.assertEqual(ransom_res["batch_summary"], "RANSOMWARE DETECTED")
        self.assertGreater(ransom_res["mean_probability"], 0.95)

        ran_manifest = self.manifest["malmem_malware_heldout.csv"]
        for pred_row, truth in zip(ransom_res["rows"], ran_manifest):
            expected_pred = "RANSOMWARE" if truth["true_label"] == 1 else "BENIGN"
            self.assertEqual(pred_row["prediction"], expected_pred)

        mixed_res = self.predictor.predict_csv(
            self.demo_dir / "malmem_mixed_heldout.csv"
        )
        self.assertEqual(mixed_res["batch_summary"], "MIXED TELEMETRY BATCH")
        mixed_truth = ben_manifest[:10] + ran_manifest[:10]
        self.assertEqual(len(mixed_res["rows"]), len(mixed_truth))
        for pred_row, truth in zip(mixed_res["rows"], mixed_truth):
            expected_pred = "RANSOMWARE" if truth["true_label"] == 1 else "BENIGN"
            self.assertEqual(pred_row["prediction"], expected_pred)

    def test_ignores_injected_label_columns(self) -> None:
        with (self.demo_dir / "malmem_benign_heldout.csv").open(
            "r", encoding="utf-8", newline=""
        ) as f:
            row = next(csv.DictReader(f))
        row["Class"] = "Malware"
        row["Category"] = "Ransomware"
        row["Filename"] = "Ransomware-Conti-fake.raw"

        res = self.predictor.predict_rows([row])
        self.assertEqual(res["rows"][0]["prediction"], "BENIGN")
        self.assertEqual(
            set(res["ignored_label_columns"]), {"Class", "Category", "Filename"}
        )

    def test_rejects_live_19_feature_windows_telemetry(self) -> None:
        live_row = {
            "total_processes": 340,
            "suspicious_process_count": 0,
            "process_spawn_rate": 0.0,
            "avg_entropy": 5.9,
            "max_entropy": 7.9,
            "high_entropy_region_count": 2,
            "file_handle_count": 1200,
            "registry_handle_count": 400,
            "network_connection_count": 25,
            "unique_external_ips": 8,
            "malfind_injection_count": 0,
            "unsigned_module_count": 0,
            "crypto_dll_count": 120,
        }
        with self.assertRaises(IncompatibleTelemetryError):
            self.predictor.predict_rows([live_row])

        with tempfile.TemporaryDirectory() as tmp:
            bad_csv = Path(tmp) / "live_windows.csv"
            with bad_csv.open("w", encoding="utf-8", newline="") as f:
                writer = csv.DictWriter(f, fieldnames=list(live_row.keys()))
                writer.writeheader()
                writer.writerow(live_row)
            with self.assertRaises(IncompatibleTelemetryError):
                self.predictor.predict_csv(bad_csv)

    def test_rejects_non_finite_and_missing_features(self) -> None:
        with (self.demo_dir / "malmem_benign_heldout.csv").open(
            "r", encoding="utf-8", newline=""
        ) as f:
            row = next(csv.DictReader(f))

        nan_row = dict(row)
        nan_row["pslist.nproc"] = "NaN"
        with self.assertRaises(IncompatibleTelemetryError):
            self.predictor.predict_rows([nan_row])

        incomplete_row = {k: v for k, v in list(row.items())[:10]}
        with self.assertRaises(IncompatibleTelemetryError):
            self.predictor.predict_rows([incomplete_row])

    def test_column_reordering_and_55_raw_schema(self) -> None:
        with (self.demo_dir / "malmem_malware_heldout.csv").open(
            "r", encoding="utf-8", newline=""
        ) as f:
            row = next(csv.DictReader(f))

        baseline = self.predictor.predict_rows([row])["rows"][0]["ransomware_probability"]
        reordered = {k: row[k] for k in reversed(list(row.keys()))}
        reordered["pslist.nprocs64bit"] = 0
        reordered["handles.nport"] = 0
        reordered["svcscan.interactive_process_services"] = 0

        res = self.predictor.predict_rows([reordered])
        self.assertAlmostEqual(
            res["rows"][0]["ransomware_probability"], baseline, places=10
        )

    def test_missing_model_fails_safe(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            broken = EmpiricalPredictor(model_dir=tmp)
            self.assertFalse(broken.is_ready)
            with self.assertRaises(EmpiricalModelUnavailableError):
                broken.predict_csv(self.demo_dir / "malmem_benign_heldout.csv")

    def test_metadata_contains_required_scientific_metrics_and_limitations(self) -> None:
        meta = self.predictor.get_metadata()
        comp = meta.get("model_comparison", {})
        for model_name in ("Random Forest", "Logistic Regression", "Gradient Boosting"):
            self.assertIn(model_name, comp)
            m = comp[model_name]
            for metric_key in (
                "accuracy",
                "precision",
                "recall",
                "f1_score",
                "confusion_matrix",
                "false_positive_rate",
                "false_negative_rate",
                "brier_score",
                "ece",
                "calibration_bins",
            ):
                self.assertIn(metric_key, m)

        self.assertEqual(len(meta.get("leave_one_family_out_rf", {})), 5)
        self.assertGreaterEqual(len(meta.get("limitations", [])), 3)

        audit = meta.get("leakage_and_bias_audit", {})
        self.assertEqual(
            audit.get("selection_method"),
            "train_inner_grouped_validation_no_test_peeking",
        )
        self.assertEqual(audit.get("cross_split_exact_overlap"), 0)
        self.assertEqual(audit.get("cross_split_sha256_hash_overlap"), 0)
        dup_counts = audit.get("duplicate_and_conflict_counts", {})
        self.assertEqual(dup_counts.get("conflicting_label_vectors_exact"), 0)
        self.assertEqual(dup_counts.get("conflicting_label_vectors_rounded_2dp"), 0)

    def test_concurrent_live_and_empirical_loading_no_deadlock(self) -> None:
        import concurrent.futures
        from ml.predictor import MLPredictor, preload_model, wait_for_preload

        preload_model(async_load=True)
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            futs = [
                pool.submit(EmpiricalPredictor, None, False),
                pool.submit(EmpiricalPredictor, None, False),
                pool.submit(lambda: MLPredictor().load_model()),
                pool.submit(wait_for_preload, 15.0),
            ]
            results = [f.result(timeout=20.0) for f in futs]

        self.assertTrue(results[0].is_ready)
        self.assertTrue(results[1].is_ready)
        self.assertTrue(results[2])
        self.assertTrue(results[3])


if __name__ == "__main__":
    unittest.main()
