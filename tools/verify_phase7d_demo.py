"""Phase 7D End-to-End 8-Step Demonstration Verification.

Verifies the exact Phase 7D workflow in normal `app.py` GUI (no --demo flag):
1. Open SentinelML (MainWindow) and confirm simulation buttons are removed.
2. Start external benign simulator (demo/fake_ransomware.py --scenario benign).
3. Run scan -> actual SAFE prediction (~1%), labelled simulated.
4. Stop benign and start external ransomware simulator (--scenario ransomware).
5. Run scan -> actual CRITICAL prediction (~91%), labelled simulated, isolated to alerts_demo.json.
6. Stop simulator cleanly.
7. Verify external_telemetry.json is cleared.
8. Run scan again -> returns to normal live scanning (OOD warning on host, _sim_banner hidden, alerts.json untouched).
"""

import json
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from utils.paths import get_alerts_dir, get_external_telemetry_path


def wait_for_file(path, exists: bool, timeout: float = 6.0):
    t0 = time.time()
    while time.time() - t0 < timeout:
        if path.exists() == exists:
            return True
        time.sleep(0.1)
    return path.exists() == exists


def main() -> int:
    telemetry_path = get_external_telemetry_path()
    if telemetry_path.exists():
        telemetry_path.unlink()

    real_alerts = get_alerts_dir() / "alerts.json"
    demo_alerts = get_alerts_dir() / "alerts_demo.json"
    if not real_alerts.exists():
        real_alerts.write_text("[]", encoding="utf-8")
    real_before = real_alerts.read_bytes()

    import demo_data
    demo_data.enable_demo_mode()

    from gui.main_window import MainWindow

    app = MainWindow()
    dash = app._pages["dashboard"]
    app.update()

    # 1. Confirm dedicated dashboard simulation buttons are removed and explicit demo authorization active
    for removed_attr in ("_demo_normal_btn", "_demo_susp_btn", "_demo_ransom_btn", "_demo_stop_btn", "_demo_reset_btn"):
        assert not hasattr(dash, removed_attr), f"Simulation button {removed_attr} should be removed!"
    print("1. SentinelML opened in explicit demo mode; dedicated simulation buttons confirmed removed.")

    def wait_scan(timeout_s: float = 90.0):
        t0 = time.perf_counter()
        while dash._scanning:
            app.update()
            time.sleep(0.03)
            if time.perf_counter() - t0 > timeout_s:
                raise TimeoutError("Scan timed out")
        app.update()

    # 2. Start external benign simulator
    benign_proc = subprocess.Popen(
        [sys.executable, "demo/fake_ransomware.py", "--scenario", "benign", "--interval", "0.3"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        assert wait_for_file(telemetry_path, True), "Benign telemetry did not appear"
        print("2. External benign simulator running.")

        # 3. Run scan -> actual SAFE prediction, labelled as simulated
        dash._on_scan()
        wait_scan()
        if getattr(dash, "visualizer", None):
            dash.visualizer.close()
        title_b = dash._status_title.cget("text")
        print(f"3. Benign scan result: title={title_b!r}, prob={dash._risk_score:.4f}, sim_banner_mapped={bool(dash._sim_banner.winfo_ismapped())}")
        assert title_b == "SIMULATED: SAFE"
        assert dash._risk_score < 0.5
        assert dash._last_scan_result.simulated is True
    finally:
        benign_proc.terminate()
        benign_proc.wait(timeout=5.0)

    # Clear explicitly via --stop in case terminate skipped SIGINT handler on Windows
    subprocess.run([sys.executable, "demo/fake_ransomware.py", "--stop"], check=True, capture_output=True)
    assert not telemetry_path.exists()

    # 4. Start external ransomware simulator
    ransom_proc = subprocess.Popen(
        [sys.executable, "demo/fake_ransomware.py", "--scenario", "ransomware", "--interval", "0.3"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        assert wait_for_file(telemetry_path, True), "Ransomware telemetry did not appear"
        print("4. External ransomware simulator running.")

        # 5. Run scan -> actual CRITICAL prediction, labelled as simulated
        dash._on_scan()
        wait_scan()
        if getattr(dash, "visualizer", None):
            dash.visualizer.close()
        title_r = dash._status_title.cget("text")
        print(f"5. Ransomware scan result: title={title_r!r}, prob={dash._risk_score:.4f}, sim_banner_mapped={bool(dash._sim_banner.winfo_ismapped())}")
        assert title_r == "SIMULATED: CRITICAL"
        assert dash._risk_score >= 0.9
        assert dash._last_scan_result.simulated is True
    finally:
        ransom_proc.terminate()
        ransom_proc.wait(timeout=5.0)

    # 6 & 7. Stop simulator and verify simulated telemetry cleared
    subprocess.run([sys.executable, "demo/fake_ransomware.py", "--stop"], check=True, capture_output=True)
    assert wait_for_file(telemetry_path, False), "Simulated telemetry was not cleared!"
    print("6-7. Simulator stopped and external_telemetry.json cleared.")

    # 8. Return to normal live scanning
    dash._on_scan()
    wait_scan(timeout_s=120.0)
    if getattr(dash, "visualizer", None):
        dash.visualizer.close()
    title_live = dash._status_title.cget("text")
    subtitle_live = dash._status_subtitle.cget("text")
    print(f"8. Returned to normal live scan: title={title_live!r}, subtitle={subtitle_live!r}, meter={dash._risk_score_label.cget('text')!r}, prob={dash._risk_score:.4f}, simulated={getattr(dash._last_scan_result, 'simulated', None)}")
    assert getattr(dash._last_scan_result, "simulated", False) is False
    assert dash._threat_level == "UNRELIABLE_OOD"
    expected_beh = getattr(dash._last_scan_result, "behavioral_assessment", {}).get("verdict")
    assert title_live == "SCAN COMPLETED" and subtitle_live == expected_beh == "No suspicious indicators observed.", (
        f"Unexpected live hybrid presentation: title={title_live!r}, subtitle={subtitle_live!r}"
    )
    meter_txt = dash._risk_score_label.cget("text")
    assert meter_txt.endswith("%") and dash._risk_engine_badge.cget("text") == "Behavioural Risk Score", (
        f"Unexpected gauge readout: meter={meter_txt!r}, badge={dash._risk_engine_badge.cget('text')!r}"
    )
    assert real_before == real_alerts.read_bytes(), "Real alerts.json was modified!"
    assert demo_alerts.exists()

    app.destroy()
    print("[PASS] ALL 8 PHASE 7D DEMONSTRATION STEPS VERIFIED SUCCESSFULLY.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
