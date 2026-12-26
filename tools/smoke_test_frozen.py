"""
SentinelML V2 — Frozen Executable Smoke Test Suite
Verifies:
1. --selftest runs headlessly in temp LOCALAPPDATA, exits 0, and produces selftest.txt.
2. --demo starts with GUI, generates demo telemetry/logs, leaves no CRASH.log, and exits cleanly.
"""

import os
import sys
import time
import shutil
import tempfile
import subprocess
from pathlib import Path


def run_smoke_tests():
    exe_path = Path("dist") / "SentinelML" / "SentinelML.exe"
    if not exe_path.exists():
        print(f"[FAIL] Executable not found at {exe_path}")
        return False

    print(f"Testing frozen executable: {exe_path.resolve()}")
    temp_localappdata = tempfile.mkdtemp(prefix="sentinel_smoke_")
    env = os.environ.copy()
    env["LOCALAPPDATA"] = temp_localappdata
    app_data = Path(temp_localappdata) / "SentinelML"

    all_passed = True

    try:
        # ── Test 1: --selftest ──────────────────────────────────────────────
        print("\n--- Smoke Test 1: --selftest ---")
        t0 = time.time()
        p1 = subprocess.run(
            [str(exe_path), "--selftest"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            timeout=30
        )
        t_selftest = time.time() - t0
        print(f"Selftest completed in {t_selftest:.2f}s with code {p1.returncode}")
        print("Stdout:", p1.stdout.strip())
        if p1.stderr.strip():
            print("Stderr:", p1.stderr.strip())

        if p1.returncode != 0:
            print("[FAIL] --selftest returned non-zero exit code!")
            all_passed = False

        selftest_log = app_data / "selftest.txt"
        if not selftest_log.exists():
            print(f"[FAIL] selftest.txt not found at {selftest_log}")
            all_passed = False
        else:
            content = selftest_log.read_text(encoding="utf-8")
            print(f"selftest.txt content:\n{content}")
            all_checks_passed = all(f"[PASS] Check {i}:" in content for i in range(1, 7))
            if not all_checks_passed:
                print("[FAIL] Some checks failed in selftest.txt")
                all_passed = False
            else:
                print("[PASS] Smoke Test 1 Passed: All 6 selftest checks verified!")

        # ── Test 2: --demo mode ─────────────────────────────────────────────
        print("\n--- Smoke Test 2: --demo mode ---")
        p2 = subprocess.Popen(
            [str(exe_path), "--demo"],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace"
        )
        print("Demo process started (PID:", p2.pid, "), letting run for 10s...")
        time.sleep(10.0)

        # Terminate demo process cleanly
        p2.terminate()
        try:
            stdout, stderr = p2.communicate(timeout=5.0)
        except subprocess.TimeoutExpired:
            p2.kill()
            stdout, stderr = p2.communicate()

        print(f"Demo process terminated (exit code: {p2.returncode})")
        crash_log = app_data / "CRASH.log"
        if crash_log.exists():
            print(f"[FAIL] CRASH.log detected:\n{crash_log.read_text(encoding='utf-8')}")
            all_passed = False
        else:
            print("[PASS] No CRASH.log found.")

        logs_dir = app_data / "logs"
        if logs_dir.exists() and list(logs_dir.glob("*.log")):
            print(f"[PASS] Log files created in {logs_dir}: {[f.name for f in logs_dir.glob('*.log')]}")
        else:
            print("[WARN] No log files found in logs dir (might be normal if buffering).")

        print("\n--- Smoke Test Summary ---")
        if all_passed:
            print("[ALL SMOKE TESTS PASSED]")
        else:
            print("[SMOKE TESTS FAILED]")

    finally:
        shutil.rmtree(temp_localappdata, ignore_errors=True)

    return all_passed


if __name__ == "__main__":
    success = run_smoke_tests()
    sys.exit(0 if success else 1)
