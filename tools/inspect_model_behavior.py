"""Inspect how saved_model.pkl separates benign vs suspicious vs ransomware regions across trees."""
import json
import warnings
import joblib
import numpy as np

with warnings.catch_warnings():
    warnings.simplefilter("ignore")
    model = joblib.load("models/saved_model.pkl")
    scaler = joblib.load("models/scaler.pkl")

names = list(scaler.feature_names_in_)
mean = scaler.mean_
scale = scaler.scale_

# Let's check single-feature sweep across min/median/max to see which direction pushes toward 0 vs 1
print("=== TREE DIRECTIONAL SENSITIVITY AROUND SCALER MEAN - 0.5*SCALE ===")
base = np.maximum(0.0, mean - 0.5 * scale)
with warnings.catch_warnings():
    warnings.simplefilter("ignore")
    p_base = float(model.predict_proba(scaler.transform([base]))[0, 1])
    print(f"Base (mean - 0.5*scale, clamped >=0): {p_base:.4f}")
    for i, n in enumerate(names):
        v0 = base.copy(); v0[i] = 0.0
        v_hi = base.copy(); v_hi[i] = mean[i] + 2.0 * scale[i]
        p0 = float(model.predict_proba(scaler.transform([v0]))[0, 1])
        p_hi = float(model.predict_proba(scaler.transform([v_hi]))[0, 1])
        print(f"{i:02d} {n:<26} at_0={p0:.3f} | at_m+2s={p_hi:.3f} (diff={p_hi-p0:+.3f})")

    # Test plausible Windows-training-aligned scenarios:
    benign_vec = np.array([[
        75,    # total_processes
        0,     # suspicious_process_count
        4.2,   # avg_entropy
        5.8,   # max_entropy
        0,     # high_entropy_region_count
        0,     # malfind_injection_count
        3,     # crypto_dll_count
        0,     # cmd_vssadmin_count
        18,    # network_connection_count
        3,     # unique_external_ips
        250,   # file_handle_count
        45,    # registry_handle_count
        1,     # orphan_process_count
        0,     # powershell_process_count
        0,     # unsigned_module_count
        0,     # suspicious_mutex_count
        0,     # abnormal_privilege_count
        2,     # suspicious_thread_count
        0,     # defender_tampering_count
    ]], dtype=np.float64)

    suspicious_vec = np.array([[
        105,   # total_processes
        4,     # suspicious_process_count
        6.4,   # avg_entropy
        7.4,   # max_entropy
        12,    # high_entropy_region_count
        5,     # malfind_injection_count
        8,     # crypto_dll_count
        3,     # cmd_vssadmin_count
        55,    # network_connection_count
        14,    # unique_external_ips
        720,   # file_handle_count
        160,   # registry_handle_count
        4,     # orphan_process_count
        2,     # powershell_process_count
        4,     # unsigned_module_count
        1,     # suspicious_mutex_count
        2,     # abnormal_privilege_count
        18,    # suspicious_thread_count
        1,     # defender_tampering_count
    ]], dtype=np.float64)

    ransomware_vec = np.array([[
        135,   # total_processes
        14,    # suspicious_process_count
        7.6,   # avg_entropy
        7.98,  # max_entropy
        42,    # high_entropy_region_count
        16,    # malfind_injection_count
        14,    # crypto_dll_count
        7,     # cmd_vssadmin_count
        95,    # network_connection_count
        38,    # unique_external_ips
        1300,  # file_handle_count
        260,   # registry_handle_count
        11,    # orphan_process_count
        6,     # powershell_process_count
        12,    # unsigned_module_count
        4,     # suspicious_mutex_count
        8,     # abnormal_privilege_count
        40,    # suspicious_thread_count
        5,     # defender_tampering_count
    ]], dtype=np.float64)

    for label, v in [("Benign scenario", benign_vec), ("Suspicious scenario", suspicious_vec), ("Ransomware scenario", ransomware_vec)]:
        prob = float(model.predict_proba(scaler.transform(v))[0, 1])
        print(f"\n{label}: prob = {prob:.4f}")
