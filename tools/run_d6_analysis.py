import os
import sys
import json
import time
from pathlib import Path
import numpy as np
import joblib

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from scanner.scan_engine import ScanEngine, ScanType
from scanner.live_scanner import FEATURE_NAMES
from utils.paths import resource_path

print("=" * 80)
print("SENTINELML D6 DIAGNOSTIC SUITE")
print("=" * 80)

# ── D6-1: Save one reproducible vector ────────────────────────────────────
out_dir = Path("tools/out")
out_dir.mkdir(parents=True, exist_ok=True)
live_vector_path = out_dir / "live_vector_standard.json"

print("\n[D6-1] Running full standard-user scan...")
t0 = time.time()
engine = ScanEngine()
result = engine.scan(ScanType.QUICK)
elapsed = time.time() - t0
print(f"Scan complete in {elapsed:.1f}s. State={result.state}, Threat={result.threat_level}, Prob={result.ml_probability:.4f}")

raw_features = getattr(result, "_features", [])
if isinstance(raw_features, np.ndarray):
    flat_raw = raw_features.flatten()
else:
    flat_raw = np.array(raw_features).flatten()

live_dict = {}
for i, name in enumerate(FEATURE_NAMES):
    live_dict[name] = float(flat_raw[i])

with open(live_vector_path, "w", encoding="utf-8") as f:
    json.dump(live_dict, f, indent=2)

print(f"Live vector successfully saved to: {live_vector_path}")
print(json.dumps(live_dict, indent=2))

# Load model and scaler
model_path = resource_path("models/saved_model.pkl")
scaler_path = resource_path("models/scaler.pkl")
model = joblib.load(model_path)
scaler = joblib.load(scaler_path)

feat_names = list(scaler.feature_names_in_)
means = scaler.mean_
scales = scaler.scale_
live_vals = np.array([live_dict[name] for name in feat_names], dtype=float)

# ── D6-2: Where the model actually splits ─────────────────────────────────
print("\n" + "=" * 80)
print("[D6-2] TREE SPLIT THRESHOLD ANALYSIS (Across all 100 Trees)")
print("=" * 80)

estimators = model.estimators_
n_trees = len(estimators)

tree_splits_info = []

for i, name in enumerate(feat_names):
    m = means[i]
    s = scales[i]
    live_v = live_vals[i]
    
    # Collect all split thresholds for feature i across all trees
    thresholds_scaled = []
    trees_splitting = 0
    
    for est in estimators:
        tree = est.tree_
        # tree.feature contains the feature used at each node
        # node threshold is tree.threshold[node]
        feature_mask = (tree.feature == i)
        if np.any(feature_mask):
            trees_splitting += 1
            thresholds_scaled.extend(tree.threshold[feature_mask])
            
    if thresholds_scaled:
        thresholds_scaled = np.array(thresholds_scaled)
        # Convert to raw units: thr_raw = thr_scaled * scale + mean
        thresholds_raw = thresholds_scaled * s + m
        min_thr = float(np.min(thresholds_raw))
        med_thr = float(np.median(thresholds_raw))
        max_thr = float(np.max(thresholds_raw))
    else:
        min_thr = med_thr = max_thr = float('nan')
        
    out_of_range = ""
    if live_v > max_thr:
        out_of_range = "ABOVE MAX"
    elif live_v < min_thr:
        out_of_range = "BELOW MIN"
        
    tree_splits_info.append({
        "idx": i,
        "name": name,
        "trees_count": trees_splitting,
        "total_splits": len(thresholds_scaled) if len(thresholds_scaled) else 0,
        "min_raw": min_thr,
        "med_raw": med_thr,
        "max_raw": max_thr,
        "live_val": live_v,
        "out_of_range": out_of_range,
        "mean": m,
        "scale": s
    })

hdr = f"{'Idx':<3} | {'Feature Name':<26} | {'Trees':<5} | {'Splits':<6} | {'Min Raw':<10} | {'Med Raw':<10} | {'Max Raw':<10} | {'Live Val':<10} | {'Out of Range'}"
print(hdr)
print("-" * len(hdr))
for info in tree_splits_info:
    min_s = f"{info['min_raw']:.2f}" if not np.isnan(info['min_raw']) else "N/A"
    med_s = f"{info['med_raw']:.2f}" if not np.isnan(info['med_raw']) else "N/A"
    max_s = f"{info['max_raw']:.2f}" if not np.isnan(info['max_raw']) else "N/A"
    print(f"{info['idx']:02d}  | {info['name']:<26} | {info['trees_count']:<5} | {info['total_splits']:<6} | {min_s:<10} | {med_s:<10} | {max_s:<10} | {info['live_val']:<10.2f} | {info['out_of_range']}")


# ── D6-3: Direction of each feature ───────────────────────────────────────
print("\n" + "=" * 80)
print("[D6-3] DIRECTION OF EACH FEATURE (Sweeping one feature, others held at live)")
print("=" * 80)

direction_info = []

for i, name in enumerate(feat_names):
    m = means[i]
    s = scales[i]
    live_v = live_vals[i]
    max_t = tree_splits_info[i]["max_raw"]
    if np.isnan(max_t):
        max_t = m + 3 * s
        
    sweep_vals = [
        ("mean - 2s", m - 2 * s),
        ("mean", m),
        ("mean + 2s", m + 2 * s),
        ("live_val", live_v),
        ("max_split", max_t)
    ]
    
    probs = {}
    for label, val in sweep_vals:
        vec = live_vals.copy()
        vec[i] = val
        scaled = scaler.transform([vec])
        p = float(model.predict_proba(scaled)[0, 1])
        probs[label] = p
        
    # Check direction: compare mean-2s vs mean+2s, or mean vs max_split
    p_low = probs["mean - 2s"]
    p_high = probs["mean + 2s"]
    p_live = probs["live_val"]
    
    if p_high > p_low + 0.001:
        direction = "MALICIOUS (P increases with value)"
    elif p_high < p_low - 0.001:
        direction = "BENIGN (P decreases with value)"
    else:
        # Check mean vs max_split
        if probs["max_split"] > probs["mean"] + 0.001:
            direction = "MALICIOUS (P increases at extremes)"
        elif probs["max_split"] < probs["mean"] - 0.001:
            direction = "BENIGN (P decreases at extremes)"
        else:
            direction = "FLAT / INACTIVE (No effect in this region)"
            
    direction_info.append({
        "name": name,
        "p_low": p_low,
        "p_mean": probs["mean"],
        "p_high": p_high,
        "p_live": p_live,
        "p_max_thr": probs["max_split"],
        "direction": direction
    })

hdr3 = f"{'Feature Name':<26} | {'m - 2s':<8} | {'mean':<8} | {'m + 2s':<8} | {'live':<8} | {'max_split':<9} | {'Direction'}"
print(hdr3)
print("-" * len(hdr3))
for d in direction_info:
    print(f"{d['name']:<26} | {d['p_low']:<8.4f} | {d['p_mean']:<8.4f} | {d['p_high']:<8.4f} | {d['p_live']:<8.4f} | {d['p_max_thr']:<8.4f}  | {d['direction']}")


# ── D6-4: Counterfactuals ────────────────────────────────────────────────
print("\n" + "=" * 80)
print("[D6-4] COUNTERFACTUAL EXPERIMENTS")
print("=" * 80)

base_scaled = scaler.transform([live_vals])
base_prob = float(model.predict_proba(base_scaled)[0, 1])
print(f"Base Live Vector Probability: {base_prob:.4f}")

# (a) Each of the 5 one at a time replaced with scaler mean
target_5 = ["file_handle_count", "crypto_dll_count", "total_processes", "network_connection_count", "suspicious_mutex_count"]
print("\n(a) Single feature replaced with scaler mean:")
cf_single = {}
for name in target_5:
    idx = feat_names.index(name)
    vec = live_vals.copy()
    vec[idx] = means[idx]
    scaled = scaler.transform([vec])
    p = float(model.predict_proba(scaled)[0, 1])
    delta = p - base_prob
    cf_single[name] = p
    print(f"  {name:<26} -> mean ({means[idx]:.1f}): Prob = {p:.4f} (delta = {delta:+.4f})")

# (b) All 5 together replaced with scaler mean
vec_5 = live_vals.copy()
for name in target_5:
    idx = feat_names.index(name)
    vec_5[idx] = means[idx]
scaled_5 = scaler.transform([vec_5])
prob_5 = float(model.predict_proba(scaled_5)[0, 1])
print(f"\n(b) All 5 out-of-range features replaced with scaler mean:")
print(f"  Prob = {prob_5:.4f} (delta = {prob_5 - base_prob:+.4f})")

# (c) 6 proxy features together replaced with scaler mean
proxy_6 = ["malfind_injection_count", "registry_handle_count", "unsigned_module_count", "suspicious_mutex_count", "abnormal_privilege_count", "suspicious_thread_count"]
vec_6 = live_vals.copy()
for name in proxy_6:
    idx = feat_names.index(name)
    vec_6[idx] = means[idx]
scaled_6 = scaler.transform([vec_6])
prob_6 = float(model.predict_proba(scaled_6)[0, 1])
print(f"\n(c) All 6 proxy features replaced with scaler mean:")
print(f"  Prob = {prob_6:.4f} (delta = {prob_6 - base_prob:+.4f})")

# Additional check: All 5 + all 6 together replaced with mean
all_flagged = list(set(target_5 + proxy_6))
vec_all = live_vals.copy()
for name in all_flagged:
    idx = feat_names.index(name)
    vec_all[idx] = means[idx]
scaled_all = scaler.transform([vec_all])
prob_all = float(model.predict_proba(scaled_all)[0, 1])
print(f"\n(Optional reference) Both target 5 + proxies replaced with mean:")
print(f"  Prob = {prob_all:.4f} (delta = {prob_all - base_prob:+.4f})")

# Clean baseline: ALL 19 features at mean
vec_mean = means.copy()
scaled_mean = scaler.transform([vec_mean])
prob_mean = float(model.predict_proba(scaled_mean)[0, 1])
print(f"(Optional reference) All 19 features at scaler mean:")
print(f"  Prob = {prob_mean:.4f}")

print("\n[OK] D6-1 through D6-4 analysis script complete.")
