"""Phase 7D.1 Task 1: Detailed profiler for live scan sub-steps and real GUI gaps."""

import json
import os
import sys
import time
from pathlib import Path

import psutil

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from scanner.filesystem_scanner import FilesystemScanner
from scanner.live_scanner import LiveScanner, DEFENDER_SERVICES, CRYPTO_DLLS
from scanner.scan_engine import ScanEngine, ScanType


def profile_substeps():
    print("=" * 75)
    print("TASK 1A: DETAILED SCAN SUB-STEP PROFILING")
    print("=" * 75)

    # 1. Filesystem QUICK vs FULL timing
    from utils.platform_utils import get_monitored_directories
    quick_paths = get_monitored_directories()
    print(f"QUICK monitored dirs ({len(quick_paths)}): {[str(p) for p in quick_paths]}")

    fs = FilesystemScanner()
    t0 = time.perf_counter()
    q_stats = fs.scan_paths(quick_paths, max_depth=5)
    t_fs_quick = time.perf_counter() - t0
    print(
        f"  Filesystem QUICK (depth=5): {t_fs_quick:.3f}s | files={q_stats.files_inspected:,}, "
        f"dirs={q_stats.directories_inspected:,}, skipped={q_stats.files_skipped}, denied={q_stats.access_denied}"
    )

    # 2. LiveScanner detailed sub-step timing
    ls = LiveScanner()
    t_enum_0 = time.perf_counter()
    procs = list(psutil.process_iter(["pid", "name", "exe", "ppid", "num_threads", "num_handles", "status"]))
    t_enum = time.perf_counter() - t_enum_0
    print(f"  Process enumeration (WITH status):    {t_enum:.3f}s ({len(procs)} procs)")

    t_enum_no_0 = time.perf_counter()
    procs_no = list(psutil.process_iter(["pid", "name", "exe", "ppid", "num_threads", "num_handles"]))
    t_enum_no = time.perf_counter() - t_enum_no_0
    print(f"  Process enumeration (WITHOUT status): {t_enum_no:.3f}s ({len(procs_no)} procs)")

    t0 = time.perf_counter()
    alive_pids = {p.info["pid"] for p in procs}
    _ = ls._count_suspicious_procs(procs)
    t_susp = time.perf_counter() - t0

    t0 = time.perf_counter()
    _ = ls._scan_file_entropy()
    t_ent = time.perf_counter() - t0

    t0 = time.perf_counter()
    _ = ls._count_hollow_procs(procs)
    t_hol = time.perf_counter() - t0

    t0 = time.perf_counter()
    _ = ls._count_crypto_dll_procs(procs)
    t_dll = time.perf_counter() - t0

    t0 = time.perf_counter()
    _ = ls._count_vssadmin_procs(procs)
    t_vss = time.perf_counter() - t0

    t0 = time.perf_counter()
    _ = ls._scan_network()
    t_net = time.perf_counter() - t0

    t0 = time.perf_counter()
    _ = ls._total_file_handles(procs)
    t_h1 = time.perf_counter() - t0

    t0 = time.perf_counter()
    _ = ls._registry_handle_heuristic(procs)
    t_h2 = time.perf_counter() - t0

    t0 = time.perf_counter()
    _ = ls._count_abnormal_handle_procs(procs)
    t_h3 = time.perf_counter() - t0

    t0 = time.perf_counter()
    _ = ls._count_orphan_procs(procs, alive_pids)
    _ = ls._count_powershell_procs(procs)
    _ = ls._count_suspicious_path_procs(procs)
    _ = ls._count_high_thread_procs(procs, 50)
    _ = ls._count_high_thread_procs(procs, 100)
    _ = ls._check_defender_tampering()
    t_misc = time.perf_counter() - t0

    # 3. ML inference time (preloaded vs cold)
    from ml.predictor import MLPredictor
    import numpy as np
    pred = MLPredictor()
    t0 = time.perf_counter()
    pred.load_model()
    t_ml_load = time.perf_counter() - t0
    dummy = np.zeros((1, 19), dtype=np.float64)
    t0 = time.perf_counter()
    _ = pred.predict_with_validation(dummy)
    t_ml_inf = time.perf_counter() - t0

    print("\nSub-step Breakdown:")
    print(f"  Filesystem Traversal (QUICK):     {t_fs_quick:7.3f}s")
    print(f"  Process Enum (with status):       {t_enum:7.3f}s")
    print(f"  Process Enum (without status):    {t_enum_no:7.3f}s")
    print(f"  Entropy Sampling (200 files):     {t_ent:7.3f}s")
    print(f"  Memory Map / DLL Inspection:      {t_dll:7.3f}s")
    print(f"  Network Enumeration:              {t_net:7.3f}s")
    print(f"  Handle Inspection (sum + reg + abn): {t_h1 + t_h2 + t_h3:7.3f}s (sum={t_h1:.3f}s, reg={t_h2:.3f}s, abn={t_h3:.3f}s)")
    print(f"  Misc Process/Service Checks:      {t_susp + t_hol + t_vss + t_misc:7.3f}s")
    print(f"  ML Load (cold):                   {t_ml_load:7.3f}s")
    print(f"  ML Inference + OOD validation:    {t_ml_inf*1000:7.2f}ms")


def profile_real_gui_scan():
    print("\n" + "=" * 75)
    print("TASK 1B: REAL GUI SCAN RESPONSIVENESS & PROGRESS GAPS")
    print("=" * 75)
    os.environ["SENTINELML_DEBUG"] = "1"
    os.environ["SENTINELML_DEBUG_AUTOSCANS"] = "1"

    stats_file = Path(os.environ["LOCALAPPDATA"]) / "SentinelML" / "scan_debug_stats.jsonl"
    if stats_file.exists():
        stats_file.unlink()

    import subprocess
    t0 = time.perf_counter()
    p = subprocess.run([sys.executable, "app.py"], capture_output=True, text=True, timeout=180)
    wall = time.perf_counter() - t0
    print(f"GUI exit code={p.returncode}, wall={wall:.2f}s")
    if stats_file.exists():
        lines = [json.loads(line) for line in stats_file.read_text(encoding="utf-8").splitlines() if line.strip()]
        if lines:
            rec = lines[-1]
            print("Recorded GUI Debug Metrics:", json.dumps(rec, indent=2))
            return rec
    return None


if __name__ == "__main__":
    profile_substeps()
    profile_real_gui_scan()
