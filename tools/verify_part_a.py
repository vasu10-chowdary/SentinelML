import time
import threading
import shutil
import sys
import os
from pathlib import Path

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from scanner.scan_engine import ScanEngine, ScanType, ScanState

def test_p1_cancel():
    engine1 = ScanEngine()
    res = []
    def run1():
        res.append(engine1.scan(ScanType.FULL))

    th1 = threading.Thread(target=run1)
    th1.start()
    time.sleep(1.0)
    t_cancel = time.time()
    engine1.cancel()
    th1.join(timeout=5.0)
    cancel_time = time.time() - t_cancel
    res1 = res[0]
    print(f"P1 Cancel: alive={th1.is_alive()}, took {cancel_time:.2f}s, verdict={res1.threat_level}, state={res1.state.value}")
    assert not th1.is_alive(), "Thread still alive after cancel"
    assert cancel_time < 2.5, f"Cancel took too long: {cancel_time}"
    assert res1.threat_level != "SAFE", "Threat level cannot be SAFE on cancel"
    assert res1.state.value == "cancelled", f"State was {res1.state.value}"

def test_p2_cancel():
    engine2 = ScanEngine()
    phase2_reached = threading.Event()
    def progress_cb(res_item):
        if res_item.current_phase == "Processes":
            phase2_reached.set()

    res = []
    def run2():
        # Use CUSTOM path so Phase 1 finishes quickly and Phase 2 (Processes) is reached reliably within timeout
        res.append(engine2.scan(ScanType.CUSTOM, custom_paths=[Path("models")], progress_callback=progress_cb))

    th2 = threading.Thread(target=run2)
    th2.start()
    assert phase2_reached.wait(timeout=30.0), "Phase 2 not reached within 30s"
    time.sleep(0.5)
    t_cancel = time.time()
    engine2.cancel()
    th2.join(timeout=5.0)
    cancel_time = time.time() - t_cancel
    res2 = res[0]
    print(f"P2 Cancel: alive={th2.is_alive()}, took {cancel_time:.2f}s, verdict={res2.threat_level}, state={res2.state.value}")
    assert not th2.is_alive(), "Thread still alive after cancel"
    assert cancel_time < 2.5, f"Cancel took too long: {cancel_time}"
    assert res2.threat_level != "SAFE", "Threat level cannot be SAFE on cancel"
    assert res2.state.value == "cancelled", f"State was {res2.state.value}"

def test_missing_model():
    print("--- Testing Fail-safe barrier on missing model ---")
    model_path = os.path.join("models", "saved_model.pkl")
    backup_path = os.path.join("models", "saved_model.pkl.bak")
    shutil.move(model_path, backup_path)
    try:
        engine3 = ScanEngine()
        res3 = engine3.scan(ScanType.PROCESS)
        print(f"Missing model: state={res3.state.value}, verdict={res3.threat_level}, prob={res3.ml_probability}")
        assert res3.threat_level == "ANALYSIS_ERROR", f"Expected ANALYSIS_ERROR, got {res3.threat_level}"
        assert res3.state in (ScanState.SCAN_INCOMPLETE, ScanState.ANALYSIS_ERROR), f"Expected incomplete/error state, got {res3.state}"
        assert not res3.was_successful(), "Scan must not be successful"
        assert res3.threat_level != "SAFE", "Must never result in SAFE"
    finally:
        shutil.move(backup_path, model_path)

if __name__ == "__main__":
    test_p1_cancel()
    test_p2_cancel()
    test_missing_model()
    print("ALL CANCEL & FAIL-SAFE VERIFICATIONS PASSED")
