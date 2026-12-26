"""Phase 7D.1 Task 6: Comprehensive Regression Suite & Performance Comparison."""

import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from demo.fake_ransomware import build_payload, write_telemetry
from scanner.external_telemetry import clear_external_telemetry, read_active_external_telemetry
from scanner.scan_engine import ScanEngine, ScanState, ScanType
from utils.paths import get_alerts_dir, get_external_telemetry_path, user_data_dir


def run_gui_three_consecutive_fast_scans():
    print("\n" + "=" * 75)
    print("TASK 6.3: THREE CONSECUTIVE NORMAL FAST LIVE SCANS (REAL GUI)")
    print("=" * 75)
    clear_external_telemetry()

    stats_file = user_data_dir() / "scan_debug_stats.jsonl"
    if stats_file.exists():
        stats_file.unlink()

    env = os.environ.copy()
    env["SENTINELML_DEBUG"] = "1"
    env["SENTINELML_DEBUG_AUTOSCANS"] = "3"

    t0 = time.perf_counter()
    res = subprocess.run([sys.executable, "app.py"], env=env, capture_output=True, text=True, timeout=240)
    wall = time.perf_counter() - t0
    print(f"3-scan GUI session finished in {wall:.2f}s (exit={res.returncode})")
    assert res.returncode == 0, f"GUI returned non-zero: {res.stderr}"

    records = [json.loads(line) for line in stats_file.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(records) == 3, f"Expected 3 records, got {len(records)}"

    for r in records:
        fs_t = r["phase_times_s"].get("Filesystem", 0.0)
        pr_t = r["phase_times_s"].get("Processes", 0.0)
        ml_t = r["phase_times_s"].get("ML analysis", 0.0)
        hb = r["heartbeat"]
        gaps = r["max_label_gaps_ms"]
        print(
            f"  Run {r['scan_number']}: verdict={r['threat_level']} (raw={r['probability']:.2f}) | "
            f"FS={fs_t:.2f}s, Proc={pr_t:.2f}s, ML={ml_t:.2f}s | "
            f"MaxGap[FS={gaps.get('Filesystem',0):.1f}ms, Proc={gaps.get('Processes',0):.1f}ms] | "
            f"HB[mean={hb['mean_ms']:.1f}ms, p95={hb['p95_ms']:.1f}ms, max={hb['max_ms']:.1f}ms]"
        )
    return records


def run_full_scan_and_cancellations():
    print("\n" + "=" * 75)
    print("TASK 6.4 & 6.5: FULL SCAN + CANCELLATION IN ALL PHASES")
    print("=" * 75)
    clear_external_telemetry()

    # Full Scan
    eng = ScanEngine()
    t0 = time.perf_counter()
    full_res = eng.scan(ScanType.FULL)
    full_dur = time.perf_counter() - t0
    print(
        f"  Full Scan: dur={full_dur:.2f}s | files={full_res.files_inspected:,}, dirs={full_res.directories_inspected:,}, "
        f"procs={full_res.processes_analyzed} | state={full_res.state.value}, verdict={full_res.threat_level}, raw={full_res.ml_probability:.4f}"
    )
    assert full_res.state == ScanState.OUT_OF_DISTRIBUTION

    # Cancel Phase 1 (Filesystem)
    e1 = ScanEngine()
    ev1 = threading.Event()
    out1 = []
    th1 = threading.Thread(target=lambda: out1.append(e1.scan(ScanType.QUICK, cancel_event=ev1)))
    th1.start()
    time.sleep(0.5)
    tc1 = time.perf_counter()
    ev1.set()
    e1.cancel()
    th1.join(timeout=5.0)
    print(f"  Phase 1 (Filesystem) Cancel: {time.perf_counter()-tc1:.3f}s -> {out1[0].state.value} / {out1[0].threat_level}")
    assert out1[0].state == ScanState.CANCELLED and out1[0].threat_level != "SAFE"

    # Cancel Phase 2 (Processes)
    e2 = ScanEngine()
    ev2 = threading.Event()
    p2_entered = threading.Event()
    out2 = []
    def cb2(r):
        if r.current_phase == "Processes":
            p2_entered.set()
    th2 = threading.Thread(target=lambda: out2.append(e2.scan(ScanType.CUSTOM, custom_paths=[Path("models")], progress_callback=cb2, cancel_event=ev2)))
    th2.start()
    assert p2_entered.wait(timeout=10.0)
    time.sleep(0.3)
    tc2 = time.perf_counter()
    ev2.set()
    e2.cancel()
    th2.join(timeout=5.0)
    print(f"  Phase 2 (Processes) Cancel:  {time.perf_counter()-tc2:.3f}s -> {out2[0].state.value} / {out2[0].threat_level}")
    assert out2[0].state == ScanState.CANCELLED and out2[0].threat_level != "SAFE"

    # Cancel Phase 3 (ML analysis boundary)
    e3 = ScanEngine()
    ev3 = threading.Event()
    out3 = []
    def cb3(r):
        if r.current_phase == "ML analysis":
            ev3.set()
            e3.cancel()
    with patch.object(e3, "_scan_filesystem", return_value=True):
        with patch.object(e3, "_scan_processes", return_value=True):
            out3.append(e3.scan(ScanType.CUSTOM, custom_paths=[Path("models")], progress_callback=cb3, cancel_event=ev3))
    print(f"  Phase 3 (ML Analysis) Cancel: -> {out3[0].state.value} / {out3[0].threat_level}")
    assert out3[0].state == ScanState.CANCELLED and out3[0].threat_level != "SAFE"


def run_external_sim_and_rejection():
    print("\n" + "=" * 75)
    print("TASK 6.6 - 6.10: EXTERNAL SIMULATIONS, REJECTION & ALERT ISOLATION")
    print("=" * 75)
    real_alerts = get_alerts_dir() / "alerts.json"
    if not real_alerts.exists():
        real_alerts.write_text("[]", encoding="utf-8")
    before_bytes = real_alerts.read_bytes()

    import demo_data
    t_path = get_external_telemetry_path()
    try:
        demo_data.enable_demo_mode()
        for scen, exp_level in [("benign", "SAFE"), ("suspicious", "WARNING"), ("ransomware", "CRITICAL")]:
            proc = subprocess.Popen(
                [sys.executable, "demo/fake_ransomware.py", "--scenario", scen, "--interval", "0.3"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            try:
                for _ in range(40):
                    if t_path.exists():
                        break
                    time.sleep(0.1)
                assert t_path.exists()
                res = ScanEngine().scan(ScanType.QUICK)
                print(
                    f"  External {scen:<10}: verdict={res.threat_level} | prob={res.ml_probability:.4f} | "
                    f"inf={res.inference_ms:.2f}ms | sim={res.simulated}"
                )
                assert res.simulated is True
                assert res.threat_level == exp_level
                assert res.inference_ms > 0.0
            finally:
                proc.terminate()
                proc.wait(timeout=5.0)
            subprocess.run([sys.executable, "demo/fake_ransomware.py", "--stop"], check=True, capture_output=True)
            assert not t_path.exists()
    finally:
        demo_data.disable_demo_mode()

    # Normal-mode rejection of ACTIVE valid synthetic ransomware payload (normal mode must NEVER accept synthetic telemetry)
    active_payload = build_payload("ransomware", "2026-12-26T07:30:00", ttl_seconds=30.0)
    write_telemetry(active_payload, t_path)
    with patch.object(sys, "argv", ["app.py"]):
        eng = ScanEngine()
        with patch.object(eng, "_scan_filesystem", return_value=True), \
             patch.object(eng, "_scan_processes", return_value=False):
            res_norm = eng.scan(ScanType.QUICK)
    assert res_norm.simulated is False, "Normal mode accepted active external synthetic telemetry!"
    subprocess.run([sys.executable, "demo/fake_ransomware.py", "--stop"], check=True, capture_output=True)
    print("  Normal-mode active external telemetry rejection: OK")

    # Normal-mode rejection of expired external payload
    bad_payload = build_payload("ransomware", "2026-12-26T07:30:00", ttl_seconds=-5.0)
    write_telemetry(bad_payload, t_path)
    assert read_active_external_telemetry() is None
    assert not t_path.exists()
    print("  Stale external telemetry auto-rejected & deleted: OK")

    # Verify CUSTOM / normal mode does not use external telemetry as live system infection
    assert before_bytes == real_alerts.read_bytes()
    print("  Real alerts.json byte-identical (alert isolation): OK")


def main() -> int:
    run_gui_three_consecutive_fast_scans()
    run_full_scan_and_cancellations()
    run_external_sim_and_rejection()
    print("\n[PASS] ALL PHASE 7D.1 REGRESSION BENCHMARKS PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
