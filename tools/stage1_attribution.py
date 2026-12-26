"""Stage 1 deep attribution & scenario separability check."""
import json
import os
import sys
import warnings
import joblib
import numpy as np

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from utils.paths import resource_path

with warnings.catch_warnings():
    warnings.simplefilter("ignore")
    model = joblib.load(resource_path("models/saved_model.pkl"))
    scaler = joblib.load(resource_path("models/scaler.pkl"))

names = list(scaler.feature_names_in_)
data = json.load(open("tools/out/stage1_diagnosis.json"))
vec = np.array([[data[0]["features"][n] for n in names]], dtype=np.float64)

with warnings.catch_warnings():
    warnings.simplefilter("ignore")
    base_p = float(model.predict_proba(scaler.transform(vec))[0, 1])
    print(f"Run 1 base prob: {base_p:.4f}")

    for i, n in enumerate(names):
        v = vec.copy()
        v[0, i] = scaler.mean_[i]
        p = float(model.predict_proba(scaler.transform(v))[0, 1])
        v_low = vec.copy()
        v_low[0, i] = max(0.0, scaler.mean_[i] - scaler.scale_[i])
        p_low = float(model.predict_proba(scaler.transform(v_low))[0, 1])
        print(f"{i:02d} {n:<26} live={vec[0,i]:9.2f} -> mean({scaler.mean_[i]:6.2f}): {p:.4f} ({p-base_p:+.4f}) | m-1s: {p_low:.4f} ({p_low-base_p:+.4f})")

    above_max = [
        "total_processes",
        "crypto_dll_count",
        "network_connection_count",
        "unique_external_ips",
        "file_handle_count",
        "suspicious_mutex_count",
    ]
    v_all_mean = vec.copy()
    v_all_low = vec.copy()
    for n in above_max:
        idx = names.index(n)
        v_all_mean[0, idx] = scaler.mean_[idx]
        v_all_low[0, idx] = max(0.0, scaler.mean_[idx] - scaler.scale_[idx])

    print("\nCounterfactual replacing all 6 ABOVE_MAX live-mismatch features:")
    print("  With scaler.mean_:          ", float(model.predict_proba(scaler.transform(v_all_mean))[0, 1]))
    print("  With max(0, mean - 1*std):  ", float(model.predict_proba(scaler.transform(v_all_low))[0, 1]))

    # Check clean vs suspicious vs ransomware prototype vectors in the training distribution
    v_benign_train = np.maximum(0.0, scaler.mean_ - 0.8 * scaler.scale_).reshape(1, -1)
    v_susp_train = (scaler.mean_ + 0.1 * scaler.scale_).reshape(1, -1)
    v_ransom_train = (scaler.mean_ + 1.2 * scaler.scale_).reshape(1, -1)
    print("\nTraining-distribution archetype probes:")
    print("  Benign archetype (mean - 0.8s):    ", float(model.predict_proba(scaler.transform(v_benign_train))[0, 1]))
    print("  Suspicious archetype (mean + 0.1s):", float(model.predict_proba(scaler.transform(v_susp_train))[0, 1]))
    print("  Ransomware archetype (mean + 1.2s):", float(model.predict_proba(scaler.transform(v_ransom_train))[0, 1]))
