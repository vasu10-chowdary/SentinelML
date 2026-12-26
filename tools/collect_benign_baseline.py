"""
Priority 1 Diagnostic Tool: Collect Representative Benign Windows Telemetry
==========================================================================
Measures real live Windows host feature vectors across normal benign workloads:
  1. Idle / Standard Desktop
  2. Active File Copy & Hashing Workload
  3. Multi-Application Background Workload

Computes per-feature z-scores vs the serialized StandardScaler, records
independent behavioural assessor outputs, and writes JSON evidence to
tools/out/benign_baseline_workloads.json.

Does NOT modify models, train synthetic data, or fabricate empirical malware.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from ml.predictor import FEATURE_NAMES, MLPredictor
from scanner.scan_engine import ScanEngine, ScanType


def _run_workload(label: str, scan_type: ScanType, file_io_load: bool = False) -> dict:
    tmp_dir = None
    stop_ev = threading.Event()
    worker = None

    if file_io_load:
        tmp_dir = Path(tempfile.mkdtemp(prefix="benign_io_"))
        src = tmp_dir / "payload.bin"
        src.write_bytes(b"BENIGN_WORKLOAD_BLOCK_" * 65536)

        def _io():
            idx = 0
            while not stop_ev.is_set():
                dst = tmp_dir / f"copy_{idx % 4}.bin"
                shutil.copyfile(src, dst)
                hashlib.sha256(src.read_bytes()).hexdigest()
                idx += 1
                time.sleep(0.03)

        worker = threading.Thread(target=_io, daemon=True)
        worker.start()

    try:
        eng = ScanEngine()
        t0 = time.perf_counter()
        res = eng.scan(scan_type)
        dur = time.perf_counter() - t0
        feats = res._features[0].tolist() if getattr(res, "_features", None) is not None else [0.0] * 19
        feat_dict = dict(zip(FEATURE_NAMES, [round(float(x), 4) for x in feats]))
        return {
            "workload": label,
            "scan_type": scan_type.value,
            "duration_s": round(dur, 2),
            "files_inspected": res.files_inspected,
            "processes_analyzed": res.processes_analyzed,
            "visibility": res.visibility,
            "features": feat_dict,
            "ml_probability_raw": round(float(res.ml_probability), 4),
            "ml_reliability": res.ml_reliability,
            "ood_summary": (res.ood_details or {}).get("summary"),
            "ood_max_abs_z": (res.ood_details or {}).get("max_abs_z"),
            "behavioral_verdict": (res.behavioral_assessment or {}).get("verdict"),
            "behavioral_status": (res.behavioral_assessment or {}).get("status_code"),
            "behavioral_checks": (
                f"{(res.behavioral_assessment or {}).get('checks_completed', 0)}/"
                f"{(res.behavioral_assessment or {}).get('checks_total', 0)}"
            ),
        }
    finally:
        stop_ev.set()
        if worker:
            worker.join(timeout=2.0)
        if tmp_dir and tmp_dir.exists():
            shutil.rmtree(tmp_dir, ignore_errors=True)


def main() -> int:
    pred = MLPredictor()
    assert pred.load_model()
    means = pred._scaler.mean_.tolist()
    scales = pred._scaler.scale_.tolist()

    runs = [
        _run_workload("Idle / Standard Desktop (QUICK)", ScanType.QUICK, file_io_load=False),
        _run_workload("Active File Copy & SHA256 I/O (QUICK)", ScanType.QUICK, file_io_load=True),
        _run_workload("Multi-App Background Processes (PROCESS)", ScanType.PROCESS, file_io_load=False),
    ]

    feature_summary = {}
    for idx, name in enumerate(FEATURE_NAMES):
        vals = [r["features"][name] for r in runs]
        mean_live = sum(vals) / len(vals)
        z = (mean_live - means[idx]) / (scales[idx] if scales[idx] > 1e-9 else 1.0)
        feature_summary[name] = {
            "live_min": min(vals),
            "live_max": max(vals),
            "live_mean": round(mean_live, 3),
            "train_mean": round(means[idx], 3),
            "train_std": round(scales[idx], 3),
            "z_score": round(z, 2),
        }

    out_path = Path("tools") / "out" / "benign_baseline_workloads.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    report = {
        "collected_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "workloads": runs,
        "feature_comparison": feature_summary,
        "retraining_decision": {
            "model_replaced": False,
            "reason": (
                "No public empirical labelled ransomware dataset matching SentinelML's 19 user-space "
                "telemetry schema is available offline or in audited academic datasets (EMBER, SOREL-20M, "
                "EldeRan, CIC-MalAnal2020). Retained existing model with explicit OOD gating and independent "
                "verified live behavioural assessment."
            ),
        },
    }
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print(f"Saved benign baseline telemetry report -> {out_path}")
    for r in runs:
        print(
            f"  [{r['workload']}] dur={r['duration_s']}s | beh={r['behavioral_verdict']} ({r['behavioral_checks']}) | "
            f"ml_rel={r['ml_reliability']} | raw={r['ml_probability_raw']:.4f} | max_z={r['ood_max_abs_z']}"
        )
    print("\nTop 6 OOD Feature Deviations (Live Benign Mean vs Synthetic Training):")
    top_dev = sorted(feature_summary.items(), key=lambda kv: abs(kv[1]["z_score"]), reverse=True)[:6]
    for fname, st in top_dev:
        print(
            f"  {fname:<28}: live_mean={st['live_mean']:<10} train={st['train_mean']}±{st['train_std']}  z={st['z_score']:+.1f}σ"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
