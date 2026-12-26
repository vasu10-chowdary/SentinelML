"""Phase 6F: Live testing across normal Windows workloads with OOD validation."""

import os
import shutil
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from scanner.scan_engine import ScanEngine, ScanType


def run_workload(name: str, scan_type: ScanType, custom_paths=None, copy_workload: bool = False):
    stop_copy = threading.Event()
    copy_thread = None
    temp_dir = None

    if copy_workload:
        temp_dir = Path(tempfile.mkdtemp(prefix="sentinel_copy_test_"))
        src = temp_dir / "src.bin"
        src.write_bytes(b"BENIGN_TEST_DATA_" * (1024 * 64))  # ~1 MB benign payload

        def _copy_loop():
            idx = 0
            while not stop_copy.is_set():
                dst = temp_dir / f"copy_{idx % 5}.bin"
                shutil.copyfile(src, dst)
                idx += 1
                time.sleep(0.1)

        copy_thread = threading.Thread(target=_copy_loop, daemon=True)
        copy_thread.start()

    try:
        engine = ScanEngine()
        t0 = time.perf_counter()
        res = engine.scan(scan_type, custom_paths=custom_paths)
        dur = time.perf_counter() - t0
        ood = res.ood_details or {}
        top3 = ", ".join(f"{f['name']}({f['z_score']:+.1f}σ)" for f in ood.get("ood_features", [])[:3])
        print(
            f"[{name}] dur={dur:.2f}s | state={res.state.value} | verdict={res.threat_level} | "
            f"raw={res.raw_threat_level} ({res.ml_probability:.4f}) | ood={res.ood_detected} "
            f"(cnt={ood.get('ood_count', 0)}, max_z={ood.get('max_abs_z', 0.0)}) | top=[{top3}]"
        )
        return res
    finally:
        if copy_thread:
            stop_copy.set()
            copy_thread.join(timeout=2.0)
        if temp_dir and temp_dir.exists():
            shutil.rmtree(temp_dir, ignore_errors=True)


def main() -> int:
    from utils.paths import get_alerts_dir
    real_alerts = get_alerts_dir() / "alerts.json"
    before_bytes = real_alerts.read_bytes() if real_alerts.exists() else b""

    # 1. Idle / standard desktop + active IDE/dev environment (Quick scan)
    r1 = run_workload("Desktop + IDE/Dev Tools (QUICK)", ScanType.QUICK)
    # 2. Normal benign file copying workload
    r2 = run_workload("Normal File Copying (PROCESS + Copy Loop)", ScanType.PROCESS, copy_workload=True)
    # 3. Multi-app background telemetry (PROCESS)
    r3 = run_workload("Multi-App Background Workload (PROCESS)", ScanType.PROCESS)

    after_bytes = real_alerts.read_bytes() if real_alerts.exists() else b""
    print("Real alerts.json unchanged during OOD live tests:", before_bytes == after_bytes)

    for r in (r1, r2, r3):
        assert r.ood_detected is True, "Expected live Windows telemetry to trigger OOD warning"
        assert r.threat_level == "UNRELIABLE_OOD"
        assert not r.was_successful()
        assert 0.0 <= r.ml_probability <= 1.0

    print("[PASS] Phase 6F live workload reliability checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
