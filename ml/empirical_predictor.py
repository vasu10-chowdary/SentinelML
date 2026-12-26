"""Independent Empirical ML Classifier for CIC-MalMem-2022 Volatility Telemetry.

Operates strictly on offline pre-extracted CIC-MalMem-2022 tabular CSV
telemetry (52 selected Volatility 2 features, or raw 55-feature MalMem rows).
Incompatible live 19-feature Windows psutil telemetry is explicitly rejected.
"""

from __future__ import annotations

import csv
import json
import math
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

import joblib
import numpy as np

from ml.loader_lock import safe_joblib_load
from utils.logging_config import get_ml_logger
from utils.paths import resource_path

logger = get_ml_logger()

DEFAULT_EMPIRICAL_DIR = "models/empirical"

# Label / identifier columns ignored if present in an imported CSV
IGNORED_METADATA_COLUMNS = frozenset({
    "class",
    "category",
    "filename",
    "label",
    "target",
})

# Known 19-feature live Windows psutil feature names that MUST be rejected
LIVE_WINDOWS_FEATURE_MARKERS = frozenset({
    "total_processes",
    "suspicious_process_count",
    "process_spawn_rate",
    "avg_entropy",
    "max_entropy",
    "high_entropy_region_count",
    "file_handle_count",
    "registry_handle_count",
    "network_connection_count",
    "unique_external_ips",
    "malfind_injection_count",
    "unsigned_module_count",
    "crypto_dll_count",
})


class EmpiricalModelUnavailableError(RuntimeError):
    """Raised when the empirical model, scaler, or metadata cannot be loaded."""


class IncompatibleTelemetryError(ValueError):
    """Raised when an imported CSV does not match the CIC-MalMem-2022 schema."""


class EmpiricalPredictor:
    """Loads and runs the empirically trained CIC-MalMem-2022 classifier."""

    def __init__(self, model_dir: Optional[str | Path] = None, lazy: bool = False) -> None:
        self._base_dir = (
            Path(model_dir)
            if model_dir is not None
            else Path(resource_path(DEFAULT_EMPIRICAL_DIR))
        )
        self.model: Any = None
        self.scaler: Any = None
        self.metadata: Dict[str, Any] = {}
        self.selected_features: List[str] = []
        self.scaler_mean: Optional[np.ndarray] = None
        self.scaler_scale: Optional[np.ndarray] = None
        self.positive_class_index: int = 1
        self.load_error: Optional[str] = None
        self._metadata_loaded: bool = False
        self._load_metadata()
        if not lazy:
            self._load_artifacts()

    @property
    def is_ready(self) -> bool:
        return (
            self.model is not None
            and self.scaler is not None
            and bool(self.selected_features)
            and self.load_error is None
        )

    @property
    def is_metadata_ready(self) -> bool:
        return self._metadata_loaded and bool(self.selected_features) and self.load_error is None

    def _load_metadata(self) -> None:
        meta_path = self._base_dir / "malmem_metadata.json"
        try:
            if not meta_path.is_file():
                raise FileNotFoundError(f"Missing empirical artifact: {meta_path}")
            self.metadata = json.loads(meta_path.read_text(encoding="utf-8"))
            self.selected_features = list(self.metadata.get("selected_features") or [])
            if not self.selected_features:
                raise ValueError("Empirical metadata contains no selected_features")
            self._metadata_loaded = True
        except Exception as exc:
            self.load_error = str(exc)
            logger.error("Failed to load empirical metadata: %s", exc)

    def _load_artifacts(self) -> None:
        if self.is_ready:
            return
        if not self._metadata_loaded:
            self._load_metadata()
        if not self._metadata_loaded:
            return

        model_path = self._base_dir / "malmem_model.pkl"
        scaler_path = self._base_dir / "malmem_scaler.pkl"
        meta_path = self._base_dir / "malmem_metadata.json"

        try:
            for p in (model_path, scaler_path, meta_path):
                if not p.is_file():
                    raise FileNotFoundError(f"Missing empirical artifact: {p}")

            self.scaler = safe_joblib_load(scaler_path)
            self.model = safe_joblib_load(model_path)

            if hasattr(self.model, "classes_"):
                classes = list(self.model.classes_)
                if 1 in classes:
                    self.positive_class_index = classes.index(1)
                elif len(classes) >= 2:
                    self.positive_class_index = len(classes) - 1
                else:
                    raise ValueError(f"Unexpected model.classes_: {classes}")

            if hasattr(self.scaler, "mean_") and hasattr(self.scaler, "scale_"):
                self.scaler_mean = np.asarray(self.scaler.mean_, dtype=np.float64)
                self.scaler_scale = np.asarray(self.scaler.scale_, dtype=np.float64)
            else:
                self.scaler_mean = np.asarray(
                    self.metadata.get("scaler_mean", []), dtype=np.float64
                )
                self.scaler_scale = np.asarray(
                    self.metadata.get("scaler_scale", []), dtype=np.float64
                )

            self.load_error = None
            logger.info(
                "EmpiricalPredictor ready (%s, %d features)",
                self.metadata.get("selected_model", "Unknown"),
                len(self.selected_features),
            )
        except Exception as exc:
            self.model = None
            self.scaler = None
            self.load_error = str(exc)
            logger.error("Failed to load empirical artifacts: %s", exc)

    def get_metadata(self) -> Dict[str, Any]:
        """Return training/evaluation metadata and documented limitations."""
        return dict(self.metadata)

    def validate_columns(self, fieldnames: Sequence[str]) -> Tuple[List[str], List[str]]:
        """Validate CSV column headers against the CIC-MalMem-2022 schema.

        Returns (usable_feature_columns, stripped_label_columns).
        Raises IncompatibleTelemetryError if columns do not match.
        """
        if not self.is_ready:
            self._load_artifacts()
        if not self.is_ready:
            raise EmpiricalModelUnavailableError(
                self.load_error or "Empirical model artifacts are unavailable"
            )

        cleaned = [str(c).strip() for c in fieldnames if c is not None and str(c).strip()]
        if not cleaned:
            raise IncompatibleTelemetryError("CSV file contains no column headers.")

        lower_set = {c.lower() for c in cleaned}
        live_hits = sorted(lower_set.intersection(LIVE_WINDOWS_FEATURE_MARKERS))
        if live_hits:
            raise IncompatibleTelemetryError(
                "Incompatible telemetry schema: detected SentinelML live 19-feature "
                f"Windows psutil columns ({', '.join(live_hits[:4])}). "
                "Live Windows telemetry must NOT be fed into the offline CIC-MalMem-2022 "
                "Volatility 2 empirical classifier."
            )

        stripped_labels = [c for c in cleaned if c.lower() in IGNORED_METADATA_COLUMNS]
        col_set = set(cleaned)
        missing = [f for f in self.selected_features if f not in col_set]
        if missing:
            sample_missing = ", ".join(missing[:5])
            suffix = f" (+{len(missing) - 5} more)" if len(missing) > 5 else ""
            raise IncompatibleTelemetryError(
                f"Incompatible CSV schema: missing {len(missing)} of "
                f"{len(self.selected_features)} required CIC-MalMem-2022 Volatility 2 "
                f"features ({sample_missing}{suffix})."
            )

        return list(self.selected_features), stripped_labels

    def predict_rows(self, rows: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
        """Run inference on parsed row dicts (strictly ignoring any label columns)."""
        if not self.is_ready:
            self._load_artifacts()
        if not self.is_ready:
            raise EmpiricalModelUnavailableError(
                self.load_error or "Empirical model artifacts are unavailable"
            )
        if not rows:
            raise IncompatibleTelemetryError("No telemetry rows provided for prediction.")

        first_keys = list(rows[0].keys())
        ordered_features, stripped_labels = self.validate_columns(first_keys)

        t0 = time.perf_counter()
        matrix = np.zeros((len(rows), len(ordered_features)), dtype=np.float64)
        for r_idx, row in enumerate(rows):
            for c_idx, feat in enumerate(ordered_features):
                raw_val = row.get(feat)
                try:
                    val = float(raw_val)
                except (TypeError, ValueError) as exc:
                    raise IncompatibleTelemetryError(
                        f"Row {r_idx + 1}, feature '{feat}' has non-numeric value: {raw_val!r}"
                    ) from exc
                if not math.isfinite(val):
                    raise IncompatibleTelemetryError(
                        f"Row {r_idx + 1}, feature '{feat}' is non-finite ({val!r})."
                    )
                matrix[r_idx, c_idx] = val

        X_scaled = self.scaler.transform(matrix)
        probs_all = self.model.predict_proba(X_scaled)[:, self.positive_class_index]

        safe_scale = np.where(self.scaler_scale > 1e-12, self.scaler_scale, 1.0)
        z_scores = np.abs((matrix - self.scaler_mean) / safe_scale)

        row_results: List[Dict[str, Any]] = []
        ransom_count = 0
        benign_count = 0
        ood_rows = 0

        for idx in range(len(rows)):
            prob = float(probs_all[idx])
            if not math.isfinite(prob) or prob < 0.0 or prob > 1.0:
                raise EmpiricalModelUnavailableError(
                    f"Model produced invalid probability for row {idx + 1}: {prob!r}"
                )
            pred_label = "RANSOMWARE" if prob >= 0.5 else "BENIGN"
            if pred_label == "RANSOMWARE":
                ransom_count += 1
            else:
                benign_count += 1

            row_z = z_scores[idx]
            max_z = float(np.max(row_z))
            extreme_indices = np.where(row_z > 6.0)[0]
            ood_flag = len(extreme_indices) >= 5 or max_z > 25.0
            if ood_flag:
                ood_rows += 1

            top_idx = np.argsort(-row_z)[:3]
            top_deviations = [
                {
                    "feature": ordered_features[int(i)],
                    "value": float(matrix[idx, int(i)]),
                    "z_score": round(float(row_z[int(i)]), 2),
                }
                for i in top_idx
            ]

            row_results.append({
                "row_index": idx + 1,
                "prediction": pred_label,
                "ransomware_probability": prob,
                "risk_percent": round(prob * 100.0, 2),
                "ood_warning": ood_flag,
                "max_abs_z": round(max_z, 2),
                "extreme_feature_count": int(len(extreme_indices)),
                "top_deviations": top_deviations,
            })

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        mean_prob = float(np.mean(probs_all))
        max_prob = float(np.max(probs_all))

        if ransom_count > 0 and benign_count == 0:
            batch_summary = "RANSOMWARE DETECTED"
        elif ransom_count == 0:
            batch_summary = "BENIGN TELEMETRY"
        else:
            batch_summary = "MIXED TELEMETRY BATCH"

        return {
            "status": "OK",
            "model_name": self.metadata.get("selected_model", "Empirical Classifier"),
            "dataset": self.metadata.get("dataset", "CIC-MalMem-2022"),
            "feature_count": len(ordered_features),
            "ignored_label_columns": stripped_labels,
            "row_count": len(rows),
            "ransomware_rows": ransom_count,
            "benign_rows": benign_count,
            "ood_rows": ood_rows,
            "mean_probability": mean_prob,
            "max_probability": max_prob,
            "batch_summary": batch_summary,
            "inference_ms": round(elapsed_ms, 2),
            "rows": row_results,
        }

    def predict_csv(self, csv_path: str | Path, max_rows: int = 500) -> Dict[str, Any]:
        """Load a pre-extracted CSV file and run empirical classification."""
        if not self.is_ready:
            self._load_artifacts()
        if not self.is_ready:
            raise EmpiricalModelUnavailableError(
                self.load_error or "Empirical model artifacts are unavailable"
            )

        path = Path(csv_path)
        if not path.is_file():
            raise FileNotFoundError(f"CSV file not found: {path}")

        with path.open("r", encoding="utf-8", newline="") as f:
            reader = csv.DictReader(f)
            if reader.fieldnames is None:
                raise IncompatibleTelemetryError("CSV file has no header row.")
            self.validate_columns(reader.fieldnames)

            rows: List[Dict[str, Any]] = []
            for row in reader:
                rows.append(row)
                if len(rows) >= max_rows:
                    break

        if not rows:
            raise IncompatibleTelemetryError("CSV file contains headers but zero data rows.")

        result = self.predict_rows(rows)
        result["source_file"] = str(path)
        return result
