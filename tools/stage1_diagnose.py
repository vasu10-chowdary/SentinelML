"""Stage 1 Diagnostic Script:
Inspects saved_model.pkl, scaler.pkl, feature order, model.classes_, tree split thresholds,
training mean/scale vs live system distribution, synthetic benign/ransomware sensitivity,
and runs 3 consecutive normal system scans saving raw vectors and predictions.
"""
import json
import os
import sys
import time
from pathlib import Path
import joblib
import numpy as np

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from ml.predictor import FEATURE_NAMES as PRED_FEATURES, MLPredictor
from scanner.live_scanner import FEATURE_NAMES as LIVE_FEATURES
from scanner.scan_engine import ScanEngine, ScanType
from utils.paths import resource_path


def main():
    out_dir = Path("tools/out")
    out_dir.mkdir(parents=True, exist_ok=True)

    model = joblib.load(resource_path("models/saved_model.pkl"))
    scaler = joblib.load(resource_path("models/scaler.pkl"))

    scaler_features = list(getattr(scaler, "feature_names_in_", []))

    print("=== 1. FEATURE ORDER & COMPATIBILITY ===")
    print("PRED_FEATURES == LIVE_FEATURES:", PRED_FEATURES == LIVE_FEATURES)
    print("PRED_FEATURES == scaler.feature_names_in_:", PRED_FEATURES == scaler_features)
    print("model.n_features_in_:", getattr(model, "n_features_in_", None))
    print("scaler.n_features_in_:", getattr(scaler, "n_features_in_", None))
    print("scaler.n_samples_seen_:", getattr(scaler, "n_samples_seen_", None))
    print("model.classes_:", getattr(model, "classes_", None))
    print("model.n_estimators:", getattr(model, "n_estimators", None))
    print("model.max_depth:", getattr(model, "max_depth", None))
    print("model.class_weight:", getattr(model, "class_weight", None))

    print("\n=== 2. SCALER MEAN, SCALE, FEATURE IMPORTANCES, TREE SPLIT RANGES ===")
    importances = getattr(model, "feature_importances_", np.zeros(19))
    estimators = getattr(model, "estimators_", [])
    print(f"{'Idx':<3} {'Name':<26} {'Mean':>10} {'Scale':>10} {'Imp':>7} {'Trees':>5} {'MinThrRaw':>10} {'MedThrRaw':>10} {'MaxThrRaw':>10}")
    print("-" * 100)
    tree_summary = []
    for i, name in enumerate(PRED_FEATURES):
        m = float(scaler.mean_[i])
        s = float(scaler.scale_[i])
        imp = float(importances[i])
        thrs = []
        trees_used = 0
        for est in estimators:
            t = est.tree_
            mask = (t.feature == i)
            if np.any(mask):
                trees_used += 1
                thrs.extend(t.threshold[mask])
        if thrs:
            raw_thrs = np.array(thrs) * s + m
            min_r, med_r, max_r = float(np.min(raw_thrs)), float(np.median(raw_thrs)), float(np.max(raw_thrs))
        else:
            min_r = med_r = max_r = float("nan")
        tree_summary.append((i, name, m, s, imp, trees_used, min_r, med_r, max_r))
        print(f"{i:02d}  {name:<26} {m:10.3f} {s:10.3f} {imp:7.4f} {trees_used:5d} {min_r:10.2f} {med_r:10.2f} {max_r:10.2f}")

    # Test predictor missing/NaN/Inf handling
    print("\n=== 3. MISSING / NaN / INF HANDLING ===")
    pred = MLPredictor()
    pred.load_model()
    print("Shape (1,18):", pred.predict(np.zeros((1, 18))))
    print("None:", pred.predict(None))
    vec_nan = np.zeros((1, 19)); vec_nan[0, 0] = np.nan
    print("NaN:", pred.predict(vec_nan))
    vec_inf = np.zeros((1, 19)); vec_inf[0, 0] = np.inf
    print("Inf:", pred.predict(vec_inf))

    # Synthetic calibration sanity probes
    print("\n=== 4. CALIBRATION PROBES (NO LIVE SCAN YET) ===")
    probes = {
        "all_zeros": np.zeros((1, 19)),
        "all_scaler_means": np.array([scaler.mean_]),
        "mean_minus_1_std": np.array([scaler.mean_ - scaler.scale_]),
        "mean_plus_1_std": np.array([scaler.mean_ + scaler.scale_]),
        "mean_plus_2_std": np.array([scaler.mean_ + 2.0 * scaler.scale_]),
        "mean_plus_3_std": np.array([scaler.mean_ + 3.0 * scaler.scale_]),
    }
    for label, v in probes.items():
        res = pred.predict(v)
        print(f"  {label:<20}: {res}")

    # Run 3 normal system scans
    print("\n=== 5. THREE CONSECUTIVE NORMAL SYSTEM SCANS ===")
    scans_output = []
    engine = ScanEngine()
    for run_idx in range(1, 4):
        t0 = time.perf_counter()
        res = engine.scan(ScanType.QUICK)
        dur = time.perf_counter() - t0
        raw_feats = np.asarray(getattr(res, "_features", [])).flatten().tolist()
        z_scores = [(raw_feats[i] - float(scaler.mean_[i])) / float(scaler.scale_[i]) for i in range(19)]
        scan_rec = {
            "run": run_idx,
            "state": res.state.value,
            "threat_level": res.threat_level,
            "ml_probability": float(res.ml_probability),
            "duration_s": round(dur, 2),
            "visibility": res.visibility,
            "features": {PRED_FEATURES[i]: raw_feats[i] for i in range(19)},
            "z_scores": {PRED_FEATURES[i]: round(z_scores[i], 2) for i in range(19)},
        }
        scans_output.append(scan_rec)
        print(f"Run {run_idx}: state={res.state.value}, threat={res.threat_level}, prob={res.ml_probability:.4f}, dur={dur:.2f}s, vis={res.visibility}")

    # Print feature-level z-score breakdown for Run 1
    print("\n=== 6. FEATURE DISTRIBUTION SHIFT (RUN 1 vs TRAINING SCALER) ===")
    r1 = scans_output[0]
    print(f"{'Idx':<3} {'Name':<26} {'LiveVal':>10} {'TrainMean':>10} {'TrainStd':>10} {'Z-score':>9} {'SplitStatus'}")
    print("-" * 95)
    for i, name, m, s, imp, trees_used, min_r, med_r, max_r in tree_summary:
        lv = r1["features"][name]
        zv = r1["z_scores"][name]
        status = "IN_RANGE"
        if not np.isnan(max_r) and lv > max_r:
            status = f"ABOVE_MAX ({max_r:.1f})"
        elif not np.isnan(min_r) and lv < min_r:
            status = f"BELOW_MIN ({min_r:.1f})"
        flag = " [!]" if abs(zv) > 3 else ""
        print(f"{i:02d}  {name:<26} {lv:10.2f} {m:10.2f} {s:10.2f} {zv:9.2f}{flag:<4} {status}")

    out_path = out_dir / "stage1_diagnosis.json"
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(scans_output, f, indent=2)
    print(f"\nSaved 3 scan vectors and predictions to {out_path}")


if __name__ == "__main__":
    main()
