import os
import sys
import json
import time

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from scanner.scan_engine import ScanEngine, ScanType

FEATURE_NAMES = [
    "total_processes",
    "suspicious_process_count",
    "avg_entropy",
    "max_entropy",
    "high_entropy_region_count",
    "malfind_injection_count",
    "crypto_dll_count",
    "cmd_vssadmin_count",
    "network_connection_count",
    "unique_external_ips",
    "file_handle_count",
    "registry_handle_count",
    "orphan_process_count",
    "powershell_process_count",
    "unsigned_module_count",
    "suspicious_mutex_count",
    "abnormal_privilege_count",
    "suspicious_thread_count",
    "defender_tampering_count"
]

def main():
    engine = ScanEngine()
    phase_times = {}
    current_phase = [None]
    phase_start = [time.perf_counter()]

    def on_progress(res):
        phase = res.current_phase
        if phase != current_phase[0]:
            now = time.perf_counter()
            if current_phase[0]:
                phase_times[current_phase[0]] = round(now - phase_start[0], 2)
            current_phase[0] = phase
            phase_start[0] = now

    t0 = time.perf_counter()
    res = engine.scan(ScanType.FULL, progress_callback=on_progress)
    total_time = time.perf_counter() - t0
    now = time.perf_counter()
    if current_phase[0]:
        phase_times[current_phase[0]] = round(now - phase_start[0], 2)

    import numpy as np
    features = getattr(res, "_features", [])
    features = [float(x) for x in np.asarray(features).flatten()]
    data = {
        "threat_level": res.threat_level,
        "probability": float(res.ml_probability),
        "total_time_s": round(total_time, 2),
        "phase_times_s": phase_times,
        "feature_vector": features,
        "features_dict": {name: features[i] if i < len(features) else None for i, name in enumerate(FEATURE_NAMES)}
    }
    print(json.dumps(data, indent=2))

if __name__ == "__main__":
    main()
