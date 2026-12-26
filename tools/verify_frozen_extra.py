"""
SentinelML V2 — Additional Frozen Distribution Verifications
1. Run from a path containing spaces
2. Missing model in frozen directory produces ANALYSIS_ERROR (never SAFE)
3. Single instance mutex enforcement
"""

import os
import sys
import time
import shutil
import tempfile
import subprocess
from pathlib import Path


def test_space_path():
    print("\n--- Test 1: Space in Path ---")
    base_tmp = Path(tempfile.gettempdir()) / "Sentinel ML Test Spaces"
    shutil.rmtree(base_tmp, ignore_errors=True)
    shutil.copytree(Path("dist") / "SentinelML", base_tmp)
    
    exe = base_tmp / "SentinelML.exe"
    p = subprocess.run([str(exe), "--selftest"], capture_output=True, text=True, timeout=90)
    print(f"Space path test exit code: {p.returncode}")
    shutil.rmtree(base_tmp, ignore_errors=True)
    assert p.returncode == 0, f"Expected 0 from space path, got {p.returncode}"
    print("[PASS] Executable runs cleanly from path containing spaces.")


def test_frozen_missing_model():
    print("\n--- Test 2: Missing Model in Frozen Package ---")
    base_tmp = Path(tempfile.gettempdir()) / "SentinelML_MissingModel_Test"
    shutil.rmtree(base_tmp, ignore_errors=True)
    shutil.copytree(Path("dist") / "SentinelML", base_tmp)
    
    # Remove saved_model.pkl from models
    model_file = base_tmp / "_internal" / "models" / "saved_model.pkl"
    if not model_file.exists():
        model_file = base_tmp / "models" / "saved_model.pkl"
    assert model_file.exists(), f"Could not find model file in {base_tmp}"
    model_file.unlink()
    
    exe = base_tmp / "SentinelML.exe"
    p = subprocess.run([str(exe), "--selftest"], capture_output=True, text=True, timeout=90)
    print(f"Missing model selftest exit code: {p.returncode} (expected 1)")
    shutil.rmtree(base_tmp, ignore_errors=True)
    assert p.returncode == 1, f"Expected selftest exit 1 on missing model, got {p.returncode}"
    print("[PASS] Missing model correctly fails selftest.")


def test_single_instance_frozen():
    print("\n--- Test 3: Single-Instance Mutex on Frozen EXE ---")
    exe = Path("dist") / "SentinelML" / "SentinelML.exe"
    
    # Launch instance 1 normally
    p1 = subprocess.Popen([str(exe), "--no-animation"])
    time.sleep(2.5)
    
    try:
        # Check mutex from another process
        import ctypes
        from ctypes import wintypes
        kernel32 = ctypes.windll.kernel32
        kernel32.CreateMutexW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
        kernel32.CreateMutexW.restype = wintypes.HANDLE
        
        handle = kernel32.CreateMutexW(None, False, "Local\\SentinelML_V2_SingleInstance")
        err = kernel32.GetLastError()
        print(f"Mutex test on running frozen EXE: last_error={err} (183=ERROR_ALREADY_EXISTS)")
        if handle:
            kernel32.CloseHandle(handle)
        assert err == 183, f"Expected ERROR_ALREADY_EXISTS (183), got {err}"
        print("[PASS] Mutex correctly held by frozen process.")
    finally:
        p1.terminate()
        try:
            p1.wait(timeout=5)
        except Exception:
            p1.kill()


if __name__ == "__main__":
    test_space_path()
    test_frozen_missing_model()
    test_single_instance_frozen()
    print("\n[ALL EXTRA FROZEN TESTS PASSED]")
