"""
SentinelML V2 - ML Predictor
==============================
Handles model loading, scaling, prediction, and threat classification.
"""

import json
import logging
import threading
import warnings
from pathlib import Path
from typing import Optional, Tuple

import joblib
import numpy as np

from ml.loader_lock import safe_joblib_load
from utils.logging_config import get_ml_logger
from utils.paths import resource_path

log = get_ml_logger()

# Feature names in exact order expected by scaler/model
FEATURE_NAMES = [
    "total_processes","suspicious_process_count","avg_entropy","max_entropy",
    "high_entropy_region_count","malfind_injection_count","crypto_dll_count",
    "cmd_vssadmin_count","network_connection_count","unique_external_ips",
    "file_handle_count","registry_handle_count","orphan_process_count",
    "powershell_process_count","unsigned_module_count","suspicious_mutex_count",
    "abnormal_privilege_count","suspicious_thread_count","defender_tampering_count",
]

# ── Background Preloading Cache ──────────────────────────────────────────
_cached_model = None
_cached_scaler = None
_cached_threshold_critical = 0.9
_cached_threshold_warning = 0.5
_cached_expected_features = 19
_cached_model_type = "Unknown"

_preload_lock = threading.Lock()
_preload_event = threading.Event()
_preload_started = False
_preload_failed = False


def preload_model(async_load: bool = True) -> bool:
    """
    Preload ML model and scaler into memory.
    If async_load=True, executes in a background daemon thread.
    """
    global _preload_started

    with _preload_lock:
        if _preload_started:
            return True
        _preload_started = True

    def _do_load():
        global _cached_model, _cached_scaler, _cached_threshold_critical
        global _cached_threshold_warning, _cached_expected_features
        global _cached_model_type, _preload_failed

        log.info("ML background preloading started...")
        model_path = resource_path("models/saved_model.pkl")
        scaler_path = resource_path("models/scaler.pkl")
        metrics_path = resource_path("models/metrics.json")

        if not model_path.exists() or not scaler_path.exists():
            log.error("Preload failed: Model or scaler file missing")
            _preload_failed = True
            _preload_event.set()
            return False

        try:
            m = safe_joblib_load(model_path)
            s = safe_joblib_load(scaler_path)
            exp_feats = getattr(m, "n_features_in_", 19)
            m_type = type(m).__name__

            opt_crit = 0.9
            if metrics_path.exists():
                try:
                    with open(metrics_path, "r", encoding="utf-8") as f:
                        metrics = json.load(f)
                    opt = metrics.get("optimal_threshold")
                    if opt is not None:
                        opt_crit = float(opt)
                except Exception:
                    pass

            with _preload_lock:
                _cached_model = m
                _cached_scaler = s
                _cached_expected_features = exp_feats
                _cached_model_type = m_type
                _cached_threshold_critical = opt_crit
                _preload_failed = False
                _preload_event.set()

            log.info("ML pipeline preloaded successfully in background thread")
            return True

        except Exception as e:
            log.error("ML background preload failed: %s", e, exc_info=True)
            with _preload_lock:
                _preload_failed = True
                _preload_event.set()
            return False

    if async_load:
        th = threading.Thread(target=_do_load, name="MLPreloadWorker", daemon=True)
        th.start()
        return True
    else:
        return _do_load()


def wait_for_preload(timeout: float = 30.0) -> bool:
    """Wait for background preload to finish. Returns True if successfully loaded."""
    if not _preload_started:
        preload_model(async_load=True)
    _preload_event.wait(timeout=timeout)
    with _preload_lock:
        return _cached_model is not None and not _preload_failed


class MLPredictor:
    """Manages ML model and scaler, performs predictions and classification."""

    _DEFAULT_THRESHOLD_CRITICAL = 0.9
    _DEFAULT_THRESHOLD_WARNING = 0.5

    def __init__(self):
        self._model = None
        self._scaler = None
        self._threshold_critical = self._DEFAULT_THRESHOLD_CRITICAL
        self._threshold_warning = self._DEFAULT_THRESHOLD_WARNING
        self._model_loaded = False
        self._model_type = "Unknown"
        self._expected_features = 19

    def load_model(self) -> bool:
        # Check if background preload is available or in progress
        if _preload_started:
            wait_for_preload(timeout=30.0)
            with _preload_lock:
                if _cached_model is not None and not _preload_failed:
                    self._model = _cached_model
                    self._scaler = _cached_scaler
                    self._expected_features = _cached_expected_features
                    self._model_type = _cached_model_type
                    self._threshold_critical = _cached_threshold_critical
                    self._threshold_warning = self._DEFAULT_THRESHOLD_WARNING
                    self._model_loaded = True
                    log.info("Using preloaded ML pipeline (critical=%.2f, warning=%.2f)",
                             self._threshold_critical, self._threshold_warning)
                    return True
                elif _preload_failed:
                    log.error("Preload was marked as failed")
                    self._model_loaded = False
                    return False

        model_path = resource_path("models/saved_model.pkl")
        scaler_path = resource_path("models/scaler.pkl")
        metrics_path = resource_path("models/metrics.json")

        log.info("Loading ML model from: %s", model_path)

        if not model_path.exists():
            log.error("Model file not found: %s", model_path)
            return False
        if not scaler_path.exists():
            log.error("Scaler file not found: %s", scaler_path)
            return False

        try:
            self._model = safe_joblib_load(model_path)
            self._model_type = type(self._model).__name__
            
            if hasattr(self._model, "n_features_in_"):
                self._expected_features = self._model.n_features_in_

            self._scaler = safe_joblib_load(scaler_path)
            
            if metrics_path.exists():
                try:
                    with open(metrics_path, "r", encoding="utf-8") as f:
                        metrics = json.load(f)
                    opt_threshold = metrics.get("optimal_threshold")
                    if opt_threshold is not None:
                        self._threshold_critical = float(opt_threshold)
                except Exception as e:
                    log.warning("Failed to read metrics.json thresholds: %s", e)

            self._model_loaded = True
            log.info("ML pipeline loaded successfully (critical=%.2f, warning=%.2f)",
                     self._threshold_critical, self._threshold_warning)
            return True

        except Exception as e:
            log.error("Failed to load ML model: %s", e, exc_info=True)
            self._model_loaded = False
            return False

    def predict(self, features: np.ndarray) -> Optional[Tuple[str, float]]:
        if not self._model_loaded:
            return None

        if features is None or features.shape != (1, self._expected_features):
            log.error("Invalid feature shape")
            return None

        if not np.isfinite(features).all():
            log.error("Feature vector contains NaN or infinite values")
            return None

        try:
            # Temporarily ignore sklearn's warning about missing feature names
            # This avoids needing to import pandas in the frozen PyInstaller executable
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", category=UserWarning)
                
                log.debug("Scaling %d features...", self._expected_features)
                scaled = self._scaler.transform(features)
    
                log.debug("Running model prediction...")
                probabilities = self._model.predict_proba(scaled)

            classes = list(getattr(self._model, "classes_", [0, 1]))
            pos_idx = classes.index(1) if 1 in classes else (len(classes) - 1)
            threat_prob = float(probabilities[0][pos_idx])
            log.info("Threat probability: %.4f", threat_prob)

            if not (0.0 <= threat_prob <= 1.0):
                return None

            threat_level = self._classify(threat_prob)
            return (threat_level, threat_prob)

        except Exception as e:
            log.error("Prediction failed: %s", e, exc_info=True)
            return None

    def validate_distribution(self, features: np.ndarray, z_threshold: float = 4.0) -> dict:
        """Compare live feature vector against training StandardScaler statistics.

        Preserves original prediction without modifying scores or thresholds,
        identifying severe out-of-distribution (OOD) telemetry shifts.
        """
        if (
            not self._model_loaded
            or self._scaler is None
            or features is None
            or features.shape != (1, self._expected_features)
            or not np.isfinite(features).all()
        ):
            return {
                "is_ood": False,
                "max_abs_z": 0.0,
                "ood_count": 0,
                "ood_features": [],
                "summary": "Distribution check skipped (model or vector unavailable).",
            }

        means = getattr(self._scaler, "mean_", None)
        scales = getattr(self._scaler, "scale_", None)
        if means is None or scales is None or len(means) != self._expected_features:
            return {
                "is_ood": False,
                "max_abs_z": 0.0,
                "ood_count": 0,
                "ood_features": [],
                "summary": "Distribution check skipped (scaler statistics unavailable).",
            }

        semantic_notes = {
            "file_handle_count": "Live scanner sums all Windows kernel handles via psutil.num_handles(), whereas training telemetry averaged ~589.",
            "crypto_dll_count": "Modern Windows processes commonly load advapi32.dll/bcrypt.dll/crypt32.dll during normal UI/runtime startup.",
            "suspicious_mutex_count": "Live scanner counts processes with >50 threads (browsers/IDEs) as a mutex proxy.",
            "total_processes": "Multi-app Windows desktop runs far more background processes than the ~86-process training baseline.",
            "network_connection_count": "Active OS/browser background sockets exceed the synthetic training mean (~40.5).",
            "unique_external_ips": "Active cloud/OS endpoints exceed the synthetic training baseline (~12.7).",
        }

        vals = features[0].tolist()
        ood_features = []
        max_abs_z = 0.0

        for i, name in enumerate(FEATURE_NAMES[: self._expected_features]):
            val = float(vals[i])
            mean = float(means[i])
            scale = float(scales[i]) if float(scales[i]) > 1e-9 else 1.0
            z = (val - mean) / scale
            abs_z = abs(z)
            if abs_z > max_abs_z:
                max_abs_z = abs_z
            if abs_z > z_threshold:
                ood_features.append(
                    {
                        "name": name,
                        "value": round(val, 4),
                        "train_mean": round(mean, 4),
                        "train_std": round(scale, 4),
                        "z_score": round(z, 2),
                        "reason": semantic_notes.get(
                            name,
                            f"Value {val:.1f} deviates {z:+.1f}σ from training mean {mean:.1f}.",
                        ),
                    }
                )

        ood_features.sort(key=lambda item: abs(item["z_score"]), reverse=True)
        is_ood = bool(max_abs_z >= 8.0 or len(ood_features) >= 3)

        if is_ood:
            top_names = ", ".join(f"{f['name']} ({f['z_score']:+.1f}σ)" for f in ood_features[:3])
            summary = (
                f"Telemetry is out-of-distribution ({len(ood_features)} features > {z_threshold:.0f}σ, "
                f"max={max_abs_z:.1f}σ: {top_names}). Model reliability on this host vector is unvalidated."
            )
        else:
            summary = f"Telemetry within supported training distribution (max={max_abs_z:.1f}σ)."

        return {
            "is_ood": is_ood,
            "max_abs_z": round(float(max_abs_z), 2),
            "ood_count": len(ood_features),
            "ood_features": ood_features,
            "summary": summary,
        }

    def predict_with_validation(self, features: np.ndarray) -> Optional[dict]:
        """Run prediction and distribution validation without modifying the raw score."""
        pred = self.predict(features)
        if pred is None:
            return None
        threat_level, threat_prob = pred
        distribution = self.validate_distribution(features)
        return {
            "threat_level": threat_level,
            "probability": threat_prob,
            "distribution": distribution,
        }

    def _classify(self, probability: float) -> str:
        if probability >= self._threshold_critical:
            return "CRITICAL"
        elif probability >= self._threshold_warning:
            return "WARNING"
        else:
            return "SAFE"

    def is_loaded(self) -> bool:
        return self._model_loaded

    def get_model_info(self) -> dict:
        return {
            "type": self._model_type,
            "expected_features": self._expected_features,
            "threshold_critical": self._threshold_critical,
            "threshold_warning": self._threshold_warning,
            "loaded": self._model_loaded,
        }

    def get_thresholds(self) -> dict:
        return {
            "critical": self._threshold_critical,
            "warning": self._threshold_warning,
        }
