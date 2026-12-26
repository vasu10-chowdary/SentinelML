"""
Runner for C1 & C2:
Executes 3 full scans in FROZEN build and 3 full scans from SOURCE through the real GUI.
Captures:
- Phase times (Filesystem, Processes, ML Analysis)
- Label updates per phase
- Longest gap between label updates per phase
- Main-thread heartbeat stats (period, count, mean, p95, max inter-tick interval)
"""

import os
import sys
import json
import time
import subprocess
from pathlib import Path

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from utils.paths import user_data_dir


def check_log_for_import_errors():
    app_log = user_data_dir() / "logs" / "app.log"
    if not app_log.exists():
        return []
    errors = []
    try:
        with open(app_log, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                if "ModuleNotFoundError" in line or "ImportError" in line:
                    errors.append(line.strip())
    except Exception as e:
        print(f"Error reading app.log: {e}")
    return errors


def run_target(target_name: str, cmd_list: list, num_scans: int = 3):
    print("=" * 80)
    print(f"Running {num_scans} Real GUI Scans for: {target_name}")
    print("=" * 80)

    stats_file = user_data_dir() / "scan_debug_stats.jsonl"
    if stats_file.exists():
        stats_file.unlink()

    env = os.environ.copy()
    env["SENTINELML_DEBUG"] = "1"
    env["SENTINELML_DEBUG_AUTOSCANS"] = str(num_scans)

    t0 = time.time()
    p = subprocess.run(cmd_list, env=env, capture_output=True, text=True, errors="replace")
    total_wall = time.time() - t0

    print(f"{target_name} process finished in {total_wall:.2f}s (returncode: {p.returncode})")
    if p.stdout.strip():
        print("Stdout:", p.stdout.strip()[:300])
    if p.stderr.strip():
        print("Stderr:", p.stderr.strip()[:300])

    import_errors = check_log_for_import_errors()
    if import_errors:
        print(f"[ERROR] Import errors found in {target_name} log:")
        for err in import_errors[-5:]:
            print("  ", err)

    records = []
    if stats_file.exists():
        with open(stats_file, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    records.append(json.loads(line))
        print(f"Captured {len(records)} scan metrics records.")
    else:
        print("[FAIL] scan_debug_stats.jsonl was not found!")

    return records


def print_comparison_table(frozen_records, source_records):
    print("\n" + "=" * 90)
    print("C1 & C2: SIDE-BY-SIDE COMPARISON: SOURCE vs FROZEN (3 REAL GUI SCANS EACH)")
    print("=" * 90)

    for run_idx in range(3):
        f_rec = frozen_records[run_idx] if run_idx < len(frozen_records) else None
        s_rec = source_records[run_idx] if run_idx < len(source_records) else None

        print(f"\n--- Scan Run {run_idx + 1} ---")
        print(f"{'Metric':<35} | {'Source':<24} | {'Frozen':<24}")
        print("-" * 90)

        # Verdict and prob
        s_verdict = f"{s_rec['threat_level']} ({s_rec['probability']:.4f})" if s_rec else "N/A"
        f_verdict = f"{f_rec['threat_level']} ({f_rec['probability']:.4f})" if f_rec else "N/A"
        print(f"{'Verdict (ML Probability)':<35} | {s_verdict:<24} | {f_verdict:<24}")

        # Phase Times
        s_fs = f"{s_rec['phase_times_s'].get('Filesystem', 0.0):.2f}s" if s_rec else "N/A"
        f_fs = f"{f_rec['phase_times_s'].get('Filesystem', 0.0):.2f}s" if f_rec else "N/A"
        print(f"{'Phase: Filesystem Time':<35} | {s_fs:<24} | {f_fs:<24}")

        s_pr = f"{s_rec['phase_times_s'].get('Processes', 0.0):.2f}s" if s_rec else "N/A"
        f_pr = f"{f_rec['phase_times_s'].get('Processes', 0.0):.2f}s" if f_rec else "N/A"
        print(f"{'Phase: Processes Time':<35} | {s_pr:<24} | {f_pr:<24}")

        s_ml = f"{s_rec['phase_times_s'].get('ML analysis', 0.0):.2f}s" if s_rec else "N/A"
        f_ml = f"{f_rec['phase_times_s'].get('ML analysis', 0.0):.2f}s" if f_rec else "N/A"
        print(f"{'Phase: ML Analysis Time':<35} | {s_ml:<24} | {f_ml:<24}")

        # Label Updates
        s_lbl_fs = str(s_rec['label_updates'].get('Filesystem', 0)) if s_rec else "N/A"
        f_lbl_fs = str(f_rec['label_updates'].get('Filesystem', 0)) if f_rec else "N/A"
        print(f"{'Label Updates: Filesystem':<35} | {s_lbl_fs:<24} | {f_lbl_fs:<24}")

        s_lbl_pr = str(s_rec['label_updates'].get('Processes', 0)) if s_rec else "N/A"
        f_lbl_pr = str(f_rec['label_updates'].get('Processes', 0)) if f_rec else "N/A"
        print(f"{'Label Updates: Processes':<35} | {s_lbl_pr:<24} | {f_lbl_pr:<24}")

        # Max Label Gap
        s_gap_fs = f"{s_rec['max_label_gaps_ms'].get('Filesystem', 0.0):.1f} ms" if s_rec else "N/A"
        f_gap_fs = f"{f_rec['max_label_gaps_ms'].get('Filesystem', 0.0):.1f} ms" if f_rec else "N/A"
        print(f"{'Max Label Gap: Filesystem':<35} | {s_gap_fs:<24} | {f_gap_fs:<24}")

        s_gap_pr = f"{s_rec['max_label_gaps_ms'].get('Processes', 0.0):.1f} ms" if s_rec else "N/A"
        f_gap_pr = f"{f_rec['max_label_gaps_ms'].get('Processes', 0.0):.1f} ms" if f_rec else "N/A"
        print(f"{'Max Label Gap: Processes':<35} | {s_gap_pr:<24} | {f_gap_pr:<24}")

        # Heartbeat stats
        s_hb = s_rec['heartbeat'] if s_rec else {}
        f_hb = f_rec['heartbeat'] if f_rec else {}

        s_hb_str = f"P={s_hb.get('period_ms')}ms, N={s_hb.get('count')}" if s_hb else "N/A"
        f_hb_str = f"P={f_hb.get('period_ms')}ms, N={f_hb.get('count')}" if f_hb else "N/A"
        print(f"{'Heartbeat (Period, Ticks)':<35} | {s_hb_str:<24} | {f_hb_str:<24}")

        s_hb_mean = f"{s_hb.get('mean_ms', 0.0):.1f} ms" if s_hb else "N/A"
        f_hb_mean = f"{f_hb.get('mean_ms', 0.0):.1f} ms" if f_hb else "N/A"
        print(f"{'Heartbeat Mean Interval':<35} | {s_hb_mean:<24} | {f_hb_mean:<24}")

        s_hb_p95 = f"{s_hb.get('p95_ms', 0.0):.1f} ms" if s_hb else "N/A"
        f_hb_p95 = f"{f_hb.get('p95_ms', 0.0):.1f} ms" if f_hb else "N/A"
        print(f"{'Heartbeat p95 Interval':<35} | {s_hb_p95:<24} | {f_hb_p95:<24}")

        s_hb_max = f"{s_hb.get('max_ms', 0.0):.1f} ms" if s_hb else "N/A"
        f_hb_max = f"{f_hb.get('max_ms', 0.0):.1f} ms" if f_hb else "N/A"
        print(f"{'Heartbeat Max Interval':<35} | {s_hb_max:<24} | {f_hb_max:<24}")

    print("=" * 90)


def main():
    frozen_exe = Path("dist") / "SentinelML" / "SentinelML.exe"
    if not frozen_exe.exists():
        print(f"Error: {frozen_exe} not found!")
        sys.exit(1)

    # 1. Run 3 scans in Frozen Build
    frozen_records = run_target("FROZEN BUILD", [str(frozen_exe)], num_scans=3)

    # 2. Run 3 scans from Source
    source_records = run_target("SOURCE CODE", [sys.executable, "app.py"], num_scans=3)

    # 3. Print side-by-side comparison table
    print_comparison_table(frozen_records, source_records)


if __name__ == "__main__":
    main()
