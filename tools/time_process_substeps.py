"""Timing diagnostic for every sub-step in LiveScanner.scan_system.
"""
import time
import psutil
from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from scanner.live_scanner import LiveScanner

def timed_substeps():
    scanner = LiveScanner()
    timings = []
    
    t_start = time.perf_counter()
    print("=" * 80)
    print("G3 DIAGNOSTIC: TIMING EVERY SUB-STEP IN scan_system")
    print("=" * 80)

    def log_step(name, start_t, end_t, extra=""):
        dur = end_t - start_t
        timings.append((name, dur, extra))
        print(f"[{start_t - t_start:6.2f}s -> {end_t - t_start:6.2f}s] {name:35s}: {dur*1000:7.1f} ms {extra}")

    # Step 1: Snapshot enumeration
    s = time.perf_counter()
    procs = []
    for idx, p in enumerate(psutil.process_iter(["pid","name","exe","ppid","num_threads","num_handles","status"])):
        procs.append(p)
        scanner._attempted_pids.add(p.pid)
    e = time.perf_counter()
    log_step("1. Process Enumeration (snapshot)", s, e, f"({len(procs)} procs)")

    # Step 2: Alive PIDs set
    s = time.perf_counter()
    alive_pids = {p.info["pid"] for p in procs if "pid" in p.info}
    e = time.perf_counter()
    log_step("2. Build alive_pids set", s, e)

    # Step 3: Suspicious procs [1]
    s = time.perf_counter()
    v1 = scanner._count_suspicious_procs(procs)
    e = time.perf_counter()
    log_step("3. _count_suspicious_procs [1]", s, e, f"(val={v1})")

    # Step 4: File entropy [2, 3, 4]
    s = time.perf_counter()
    v2, v3, v4 = scanner._scan_file_entropy()
    e = time.perf_counter()
    log_step("4. _scan_file_entropy [2, 3, 4]", s, e, f"(avg={v2:.2f}, max={v3:.2f})")

    # Step 5: Hollow procs [5]
    s = time.perf_counter()
    v5 = scanner._count_hollow_procs(procs)
    e = time.perf_counter()
    log_step("5. _count_hollow_procs [5]", s, e, f"(val={v5})")

    # Step 6: Crypto DLL procs [6] (memory_maps)
    s = time.perf_counter()
    v6 = scanner._count_crypto_dll_procs(procs)
    e = time.perf_counter()
    log_step("6. _count_crypto_dll_procs [6]", s, e, f"(val={v6})")

    # Step 7: Vssadmin procs [7]
    s = time.perf_counter()
    v7 = scanner._count_vssadmin_procs(procs)
    e = time.perf_counter()
    log_step("7. _count_vssadmin_procs [7]", s, e, f"(val={v7})")

    # Step 8: Network scan [8, 9]
    s = time.perf_counter()
    v8, v9 = scanner._scan_network()
    e = time.perf_counter()
    log_step("8. _scan_network [8, 9]", s, e, f"(conns={v8}, ips={v9})")

    # Step 9: Total file handles [10]
    s = time.perf_counter()
    v10 = scanner._total_file_handles(procs)
    e = time.perf_counter()
    log_step("9. _total_file_handles [10]", s, e, f"(val={v10})")

    # Step 10: Registry handle heuristic [11]
    s = time.perf_counter()
    v11 = scanner._registry_handle_heuristic(procs)
    e = time.perf_counter()
    log_step("10. _registry_handle_heuristic [11]", s, e, f"(val={v11})")

    # Step 11: Orphan procs [12]
    s = time.perf_counter()
    v12 = scanner._count_orphan_procs(procs, alive_pids)
    e = time.perf_counter()
    log_step("11. _count_orphan_procs [12]", s, e, f"(val={v12})")

    # Step 12: Powershell procs [13]
    s = time.perf_counter()
    v13 = scanner._count_powershell_procs(procs)
    e = time.perf_counter()
    log_step("12. _count_powershell_procs [13]", s, e, f"(val={v13})")

    # Step 13: Suspicious path procs [14]
    s = time.perf_counter()
    v14 = scanner._count_suspicious_path_procs(procs)
    e = time.perf_counter()
    log_step("13. _count_suspicious_path_procs [14]", s, e, f"(val={v14})")

    # Step 14: High thread procs (50) [15]
    s = time.perf_counter()
    v15 = scanner._count_high_thread_procs(procs, 50)
    e = time.perf_counter()
    log_step("14. _count_high_thread_procs (50) [15]", s, e, f"(val={v15})")

    # Step 15: Abnormal handle procs [16]
    s = time.perf_counter()
    v16 = scanner._count_abnormal_handle_procs(procs)
    e = time.perf_counter()
    log_step("15. _count_abnormal_handle_procs [16]", s, e, f"(val={v16})")

    # Step 16: High thread procs (100) [17]
    s = time.perf_counter()
    v17 = scanner._count_high_thread_procs(procs, 100)
    e = time.perf_counter()
    log_step("16. _count_high_thread_procs (100) [17]", s, e, f"(val={v17})")

    # Step 17: Defender check [18]
    s = time.perf_counter()
    v18 = scanner._check_defender_tampering()
    e = time.perf_counter()
    log_step("17. _check_defender_tampering [18]", s, e, f"(val={v18})")

    t_total = time.perf_counter() - t_start
    print("-" * 80)
    print(f"Total Process Phase Duration: {t_total:.2f}s")
    print("=" * 80)

if __name__ == "__main__":
    timed_substeps()
