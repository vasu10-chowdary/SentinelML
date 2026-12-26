"""
SentinelML V2 — Phase 7F Comprehensive Frozen Release Verification
Verifies all release artifacts in isolated temporary %LOCALAPPDATA%:
  1. --selftest on frozen SentinelML.exe
  2. Normal launch & Explicit --demo launch (no CRASH.log)
  3. Normal live scan in frozen SentinelML.exe
  4. All 3 external synthetic scenarios (benign/suspicious/ransomware) in frozen --demo mode
     using the packaged external simulator + stop_simulation.bat cleanup
  5. Normal-mode telemetry rejection in frozen SentinelML.exe (WITHOUT --demo)
  6. Real alerts.json isolation under --demo external simulation
  7. Single-instance protection (second SentinelML.exe launch exits 0, mutex=183)
  8. Portable ZIP extraction to folder with spaces + --selftest + --demo launch
  9. Silent install of SentinelML_Setup.exe, installed-tree leak audit, --selftest, and uninstall
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIST_EXE = ROOT / "dist" / "SentinelML" / "SentinelML.exe"
SETUP_EXE = ROOT / "dist" / "SentinelML_Setup.exe"
PORTABLE_ZIP = ROOT / "dist" / "SentinelML_portable.zip"
SIM_DIR = ROOT / "dist" / "SentinelML_External_Simulator"

GEMINI_REGEX = re.compile(rb"AIza[0-9A-Za-z_-]{35}")
FORBIDDEN_EXTS = {".log", ".csv", ".parquet", ".env"}
FORBIDDEN_NAMES = {"alerts.json", "alerts_demo.json", "config.json", "external_telemetry.json", "fake_ransomware.py", "heldout_manifest.json"}
ALLOWED_EMPIRICAL_DEMO_CSVS = {
    "_internal/demo_samples/malmem_benign_heldout.csv",
    "_internal/demo_samples/malmem_malware_heldout.csv",
    "_internal/demo_samples/malmem_mixed_heldout.csv",
}


def _make_env(localappdata: Path, debug_autoscans: int = 0) -> dict:
    env = os.environ.copy()
    env["LOCALAPPDATA"] = str(localappdata)
    if debug_autoscans > 0:
        env["SENTINELML_DEBUG"] = "1"
        env["SENTINELML_DEBUG_AUTOSCANS"] = str(debug_autoscans)
    else:
        env.pop("SENTINELML_DEBUG", None)
        env.pop("SENTINELML_DEBUG_AUTOSCANS", None)
    return env


def _audit_tree(folder: Path, label: str) -> None:
    count = 0
    for root, _dirs, files in os.walk(folder):
        for fname in files:
            count += 1
            p = Path(root) / fname
            rel_posix = p.relative_to(folder).as_posix()
            low = fname.lower()
            # Standard third-party scikit-learn sample toy CSVs come with sklearn's wheel;
            # allow only those and the 3 unlabeled held-out empirical demonstration CSVs.
            is_sklearn_toy = rel_posix.startswith("_internal/sklearn/datasets/data/") and low.endswith(".csv")
            is_demo_csv = rel_posix in ALLOWED_EMPIRICAL_DEMO_CSVS
            if not is_sklearn_toy and not is_demo_csv:
                if low in FORBIDDEN_NAMES or any(low.endswith(ext) for ext in FORBIDDEN_EXTS):
                    raise AssertionError(f"[{label}] Forbidden file packaged: {rel_posix}")
            try:
                if GEMINI_REGEX.search(p.read_bytes()):
                    raise AssertionError(f"[{label}] Gemini key pattern matched in: {rel_posix}")
            except OSError:
                pass
    print(f"  [PASS] Leak/dataset audit clean on {label} ({count} files checked)")


def _wait_telemetry(path: Path, should_exist: bool, timeout_s: float = 8.0) -> None:
    t0 = time.perf_counter()
    while time.perf_counter() - t0 < timeout_s:
        if path.exists() == should_exist:
            return
        time.sleep(0.1)
    raise AssertionError(f"Telemetry file {path} exists={path.exists()} (expected {should_exist})")


def main() -> int:
    for req in (DIST_EXE, SETUP_EXE, PORTABLE_ZIP, SIM_DIR):
        assert req.exists(), f"Missing release artifact: {req}"

    tmp_root = Path(tempfile.mkdtemp(prefix="sentinel_p7f_"))
    print(f"=== Phase 7F Frozen Release Verification (temp root: {tmp_root}) ===")

    try:
        # 1. --selftest
        la1 = tmp_root / "la_selftest"
        p = subprocess.run(
            [str(DIST_EXE), "--selftest"],
            env=_make_env(la1),
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert p.returncode == 0, f"Frozen --selftest failed ({p.returncode}): {p.stdout}\n{p.stderr}"
        st_txt = (la1 / "SentinelML" / "selftest.txt").read_text(encoding="utf-8")
        assert all(f"[PASS] Check {i}:" in st_txt for i in range(1, 7))
        print("1. [PASS] Frozen --selftest passed all 6 checks")

        # 2. Normal launch & Explicit --demo launch (no CRASH.log)
        for mode_name, args in [("Normal", ["--no-animation"]), ("Explicit --demo", ["--demo", "--no-animation"])]:
            la_m = tmp_root / f"la_{mode_name.replace(' ', '_')}"
            proc = subprocess.Popen([str(DIST_EXE)] + args, env=_make_env(la_m))
            time.sleep(4.5)
            assert proc.poll() is None, f"{mode_name} launch exited prematurely ({proc.returncode})"
            proc.terminate()
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            assert not (la_m / "SentinelML" / "CRASH.log").exists(), f"CRASH.log found after {mode_name} launch!"
            app_log = la_m / "SentinelML" / "logs" / "app.log"
            assert app_log.exists(), f"app.log missing after {mode_name} launch!"
            if "--demo" in args:
                assert "Demo mode enabled (--demo flag)" in app_log.read_text(encoding="utf-8", errors="replace")
            print(f"2. [PASS] {mode_name} frozen launch alive cleanly, app.log present, zero CRASH.log")

        # 3. Single-instance protection (Normal mode second launch blocked cleanly)
        la_si = tmp_root / "la_single"
        p1 = subprocess.Popen([str(DIST_EXE), "--no-animation"], env=_make_env(la_si))
        try:
            import ctypes
            from ctypes import wintypes
            user32 = ctypes.windll.user32
            kernel32 = ctypes.windll.kernel32
            kernel32.CreateMutexW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
            kernel32.CreateMutexW.restype = wintypes.HANDLE

            # Wait up to 12s for p1's window + mutex
            deadline = time.perf_counter() + 12.0
            while time.perf_counter() < deadline:
                if user32.FindWindowW(None, "SentinelML V2"):
                    break
                time.sleep(0.25)
            assert p1.poll() is None, "First instance exited early"

            h = kernel32.CreateMutexW(None, False, "Local\\SentinelML_V2_SingleInstance")
            err = kernel32.GetLastError()
            if h:
                kernel32.CloseHandle(h)
            assert err == 183, f"Expected ERROR_ALREADY_EXISTS (183), got {err}"

            p2 = subprocess.Popen([str(DIST_EXE), "--no-animation"], env=_make_env(la_si))
            t_wait = time.perf_counter() + 12.0
            msg_seen = False
            while p2.poll() is None and time.perf_counter() < t_wait:
                dlg = user32.FindWindowW(None, "SentinelML")
                if dlg:
                    msg_seen = True
                    user32.PostMessageW(dlg, 0x0010, 0, 0)  # WM_CLOSE to dismiss non-interactively
                time.sleep(0.2)
            p2.wait(timeout=5.0)
            assert p2.returncode == 0, f"Second instance exit code={p2.returncode} (expected 0)"
            assert p1.poll() is None, "First instance should still remain running"
            print(f"3. [PASS] Frozen single-instance mutex blocked second launch (err=183, p2_exit=0, fallback_dialog={msg_seen})")
        finally:
            p1.terminate()
            try:
                p1.wait(timeout=5.0)
            except Exception:
                p1.kill()

        # 4. Normal live scan in frozen SentinelML.exe
        la_live = tmp_root / "la_live"
        t0 = time.perf_counter()
        p_live = subprocess.run(
            [str(DIST_EXE), "--no-animation"],
            env=_make_env(la_live, debug_autoscans=1),
            timeout=150,
        )
        live_wall = time.perf_counter() - t0
        assert p_live.returncode == 0, f"Frozen normal live scan exited {p_live.returncode}"
        assert not (la_live / "SentinelML" / "CRASH.log").exists()
        stats_line = (la_live / "SentinelML" / "scan_debug_stats.jsonl").read_text(encoding="utf-8").strip().splitlines()[-1]
        stats_live = json.loads(stats_line)
        assert stats_live["threat_level"] == "UNRELIABLE_OOD", f"Unexpected live verdict: {stats_live}"
        assert stats_live.get("behavioral_verdict") == "No suspicious indicators observed.", stats_live
        assert stats_live.get("status_title") == "SCAN COMPLETED", stats_live
        assert stats_live.get("status_subtitle") == "No suspicious indicators observed.", stats_live
        assert stats_live.get("ml_reliability") == "UNRELIABLE_OOD", stats_live
        assert stats_live.get("risk_score_label") == "N/A", stats_live
        print(
            f"4. [PASS] Frozen Normal Live Scan: wall={live_wall:.2f}s | beh={stats_live.get('behavioral_verdict')!r} | "
            f"ml={stats_live.get('ml_reliability')} (raw={stats_live['probability']:.2f}, meter={stats_live.get('risk_score_label')}) | "
            f"FS={stats_live['phase_times_s'].get('Filesystem', 0):.2f}s | Proc={stats_live['phase_times_s'].get('Processes', 0):.2f}s"
        )

        # 5. All 3 external synthetic scenarios in frozen --demo mode + alert isolation + stop_simulation.bat
        la_demo = tmp_root / "la_demo"
        alerts_dir = la_demo / "SentinelML" / "alerts"
        alerts_dir.mkdir(parents=True, exist_ok=True)
        real_alerts = alerts_dir / "alerts.json"
        real_alerts.write_text("[]", encoding="utf-8")
        real_before = real_alerts.read_bytes()
        telemetry_path = la_demo / "SentinelML" / "external_telemetry.json"

        sim_bat_map = [
            ("benign", "start_benign.bat", "SAFE", lambda pr: pr < 0.5),
            ("suspicious", "start_suspicious.bat", "WARNING", lambda pr: 0.5 <= pr < 0.9),
            ("ransomware", "start_ransomware.bat", "CRITICAL", lambda pr: pr >= 0.9),
        ]
        for scen, bat_name, exp_verdict, prob_check in sim_bat_map:
            stats_file = la_demo / "SentinelML" / "scan_debug_stats.jsonl"
            if stats_file.exists():
                stats_file.unlink()

            sim_proc = subprocess.Popen(
                ["cmd", "/c", str(SIM_DIR / bat_name)],
                env=_make_env(la_demo),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                creationflags=subprocess.CREATE_NEW_PROCESS_GROUP,
            )
            try:
                _wait_telemetry(telemetry_path, True, timeout_s=8.0)
                p_sim = subprocess.run(
                    [str(DIST_EXE), "--demo", "--no-animation"],
                    env=_make_env(la_demo, debug_autoscans=1),
                    timeout=90,
                )
                assert p_sim.returncode == 0, f"Frozen --demo {scen} exited {p_sim.returncode}"
                assert not (la_demo / "SentinelML" / "CRASH.log").exists()
                sc_stats = json.loads(stats_file.read_text(encoding="utf-8").strip().splitlines()[-1])
                assert sc_stats["threat_level"] == exp_verdict, f"{scen}: {sc_stats}"
                assert prob_check(sc_stats["probability"]), f"{scen} prob out of range: {sc_stats}"
                print(
                    f"5. [PASS] Frozen --demo {scen:<10}: verdict={sc_stats['threat_level']} | "
                    f"prob={sc_stats['probability']:.4f}"
                )
            finally:
                stop_p = subprocess.run(
                    ["cmd", "/c", str(SIM_DIR / "stop_simulation.bat")],
                    env=_make_env(la_demo),
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                try:
                    sim_proc.wait(timeout=5.0)
                except subprocess.TimeoutExpired:
                    sim_proc.kill()
                    sim_proc.wait()
                assert stop_p.returncode == 0
                _wait_telemetry(telemetry_path, False, timeout_s=5.0)

        demo_alerts = alerts_dir / "alerts_demo.json"
        assert demo_alerts.exists(), "alerts_demo.json was not created during --demo ransomware run"
        assert real_alerts.read_bytes() == real_before, "Real alerts.json was modified during --demo!"
        print("6. [PASS] stop_simulation.bat stopped simulator + cleared telemetry; real alerts.json byte-identical")

        # 7. Normal-mode telemetry rejection in frozen SentinelML.exe (WITHOUT --demo)
        la_rej = tmp_root / "la_reject"
        rej_tel = la_rej / "SentinelML" / "external_telemetry.json"
        sim_proc = subprocess.Popen(
            ["cmd", "/c", str(SIM_DIR / "start_ransomware.bat")],
            env=_make_env(la_rej),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP,
        )
        try:
            _wait_telemetry(rej_tel, True, timeout_s=8.0)
            p_rej = subprocess.run(
                [str(DIST_EXE), "--no-animation"],
                env=_make_env(la_rej, debug_autoscans=1),
                timeout=150,
            )
            assert p_rej.returncode == 0
            rej_stats = json.loads((la_rej / "SentinelML" / "scan_debug_stats.jsonl").read_text(encoding="utf-8").strip().splitlines()[-1])
            assert rej_stats["threat_level"] == "UNRELIABLE_OOD", f"Normal mode accepted synthetic telemetry! {rej_stats}"
            app_log_txt = (la_rej / "SentinelML" / "logs" / "app.log").read_text(encoding="utf-8", errors="replace")
            assert "External synthetic telemetry detected in NORMAL mode" in app_log_txt
            print(
                f"7. [PASS] Frozen Normal-mode rejected active synthetic ransomware telemetry "
                f"(executed live scan: {rej_stats['threat_level']}, raw={rej_stats['probability']:.2f})"
            )
        finally:
            subprocess.run(["cmd", "/c", str(SIM_DIR / "stop_simulation.bat")], env=_make_env(la_rej), capture_output=True, timeout=15)
            try:
                sim_proc.wait(timeout=5.0)
            except Exception:
                sim_proc.kill()
                sim_proc.wait()

        # 8. Portable ZIP verification in path with spaces
        port_dir = tmp_root / "Portable With Spaces"
        with zipfile.ZipFile(PORTABLE_ZIP, "r") as zf:
            zf.extractall(port_dir)
        port_exe = port_dir / "SentinelML" / "SentinelML.exe"
        assert port_exe.exists()
        la_port = tmp_root / "la_portable"
        assert subprocess.run([str(port_exe), "--selftest"], env=_make_env(la_port), capture_output=True, timeout=90).returncode == 0
        p_port = subprocess.Popen([str(port_exe), "--demo", "--no-animation"], env=_make_env(la_port))
        time.sleep(3.5)
        assert p_port.poll() is None
        p_port.terminate()
        p_port.wait(timeout=5.0)
        assert not (la_port / "SentinelML" / "CRASH.log").exists()
        print("8. [PASS] Portable ZIP extracted to spaced path, --selftest passed, --demo launched cleanly")

        # 9. Installer silent install -> file audit -> --selftest -> silent uninstall
        inst_dir = tmp_root / "Installed_SentinelML"
        p_inst = subprocess.run(
            [str(SETUP_EXE), "/VERYSILENT", "/CURRENTUSER", "/NORESTART", f"/DIR={inst_dir}"],
            timeout=120,
        )
        assert p_inst.returncode == 0, f"Installer failed with code {p_inst.returncode}"
        inst_exe = inst_dir / "SentinelML.exe"
        assert inst_exe.exists(), "Installed SentinelML.exe missing"
        _audit_tree(inst_dir, "Installed Directory")
        la_inst = tmp_root / "la_installed"
        assert subprocess.run([str(inst_exe), "--selftest"], env=_make_env(la_inst), capture_output=True, timeout=90).returncode == 0

        unins = inst_dir / "unins000.exe"
        assert unins.exists(), "Uninstaller missing"
        p_un = subprocess.run([str(unins), "/VERYSILENT", "/NORESTART"], timeout=120)
        assert p_un.returncode == 0, f"Uninstaller failed with code {p_un.returncode}"
        time.sleep(1.5)
        assert not inst_exe.exists(), "SentinelML.exe still exists after uninstall!"
        print("9. [PASS] Silent installer install -> leak audit -> --selftest -> uninstall succeeded")

        # 10. Audit dist\SentinelML and dist\SentinelML_External_Simulator
        _audit_tree(ROOT / "dist" / "SentinelML", "dist/SentinelML")
        sim_files = {p.name for p in SIM_DIR.iterdir()}
        expected_sim = {
            "fake_ransomware.py",
            "start_benign.bat",
            "start_suspicious.bat",
            "start_ransomware.bat",
            "stop_simulation.bat",
            "README.txt",
        }
        assert sim_files == expected_sim, f"Unexpected simulator files: {sim_files}"
        print(f"10. [PASS] External simulator package verified ({sorted(sim_files)})")

        # 11. Empirical packaged artifacts, 3 CSV scenarios, & 3 repeated cold preload launches
        emp_dir = ROOT / "dist" / "SentinelML" / "_internal" / "models" / "empirical"
        demo_dir = ROOT / "dist" / "SentinelML" / "_internal" / "demo_samples"
        for req_name in ("malmem_model.pkl", "malmem_scaler.pkl", "malmem_metadata.json"):
            assert (emp_dir / req_name).is_file(), f"Missing frozen empirical artifact: {req_name}"
        for csv_name in ("malmem_benign_heldout.csv", "malmem_malware_heldout.csv", "malmem_mixed_heldout.csv"):
            assert (demo_dir / csv_name).is_file(), f"Missing frozen empirical CSV: {csv_name}"

        if str(ROOT) not in sys.path:
            sys.path.insert(0, str(ROOT))
        from ml.empirical_predictor import EmpiricalPredictor, IncompatibleTelemetryError

        emp_pred = EmpiricalPredictor(model_dir=emp_dir)
        assert emp_pred.is_ready, f"Frozen empirical artifacts failed to load: {emp_pred.load_error}"
        b_res = emp_pred.predict_csv(demo_dir / "malmem_benign_heldout.csv")
        r_res = emp_pred.predict_csv(demo_dir / "malmem_malware_heldout.csv")
        m_res = emp_pred.predict_csv(demo_dir / "malmem_mixed_heldout.csv")
        assert b_res["batch_summary"] == "BENIGN TELEMETRY" and b_res["benign_rows"] == 25 and b_res["ransomware_rows"] == 0
        assert r_res["batch_summary"] == "RANSOMWARE DETECTED" and r_res["ransomware_rows"] == 25 and r_res["benign_rows"] == 0
        assert m_res["batch_summary"] == "MIXED TELEMETRY BATCH" and m_res["benign_rows"] == 10 and m_res["ransomware_rows"] == 10
        try:
            emp_pred.predict_rows([{"total_processes": 300, "avg_entropy": 5.1, "crypto_dll_count": 100}])
            raise AssertionError("EmpiricalPredictor failed to reject live 19-feature telemetry!")
        except IncompatibleTelemetryError:
            pass

        for run_idx in range(1, 4):
            la_cold = tmp_root / f"la_cold_{run_idx}"
            p_cold = subprocess.Popen([str(DIST_EXE), "--no-animation"], env=_make_env(la_cold))
            log_file = la_cold / "SentinelML" / "logs" / "app.log"
            t_wait0 = time.perf_counter()
            preload_seen = False
            while time.perf_counter() - t_wait0 < 15.0:
                if log_file.exists():
                    txt = log_file.read_text(encoding="utf-8", errors="replace")
                    if "_DeadlockError" in txt or "ML background preload failed" in txt:
                        raise AssertionError(f"Frozen cold launch {run_idx} hit preload deadlock/failure!")
                    if "ML pipeline preloaded successfully in background thread" in txt:
                        preload_seen = True
                        break
                time.sleep(0.25)
            p_cold.terminate()
            try:
                p_cold.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                p_cold.kill()
                p_cold.wait()
            assert preload_seen, f"Frozen cold launch {run_idx} did not log preload completion within 15s"
            assert not (la_cold / "SentinelML" / "CRASH.log").exists()

        print(
            f"11. [PASS] Frozen empirical artifacts & 3 CSV scenarios verified "
            f"(ben={b_res['mean_probability']:.6f}, ran={r_res['mean_probability']:.6f}, mix={m_res['mean_probability']:.6f}); "
            f"3/3 cold launches preloaded cleanly without _DeadlockError"
        )

    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)

    print("\n[PASS] ALL PHASE 7F FROZEN RELEASE VERIFICATIONS PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
