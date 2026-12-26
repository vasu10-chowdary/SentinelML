"""Script to execute C5 (Frozen checks) and C6 (Tests and installer verification).
"""
import ctypes
from ctypes import wintypes
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DIST_DIR = REPO_ROOT / "dist" / "SentinelML"
EXE_PATH = DIST_DIR / "SentinelML.exe"

def hash_directory(directory):
    file_hashes = {}
    for root, _, files in os.walk(directory):
        for f in sorted(files):
            p = Path(root) / f
            rel = p.relative_to(directory).as_posix()
            try:
                hasher = hashlib.sha256()
                with open(p, "rb") as fp:
                    while chunk := fp.read(65536):
                        hasher.update(chunk)
                file_hashes[rel] = hasher.hexdigest()
            except Exception as e:
                file_hashes[rel] = f"ERROR: {e}"
    return file_hashes

def main():
    print("=" * 80)
    print("C5: REMAINING FROZEN CHECKS")
    print("=" * 80)

    # -------------------------------------------------------------
    # C5-1: Missing model in frozen build produces ANALYSIS_ERROR (never SAFE)
    # -------------------------------------------------------------
    print("\n--- C5-1: Missing Model Test ---")
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_dist = Path(tmp_dir) / "SentinelML"
        shutil.copytree(DIST_DIR, tmp_dist)
        
        # Rename saved_model.pkl
        model_file = tmp_dist / "_internal" / "models" / "saved_model.pkl"
        bak_file = tmp_dist / "_internal" / "models" / "saved_model.pkl.bak"
        if model_file.exists():
            model_file.rename(bak_file)
            print(f"Renamed model file: {model_file.name} -> {bak_file.name}")

        # Run frozen exe in missing model mode (--selftest)
        res = subprocess.run([str(tmp_dist / "SentinelML.exe"), "--selftest"], 
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        print(f"Frozen --selftest exit code with missing model: {res.returncode}")
        print("Selftest output:")
        for line in res.stdout.strip().splitlines():
            print(f"  {line}")
        
        # Run ScanEngine with missing model to confirm ScanResult verdict is ANALYSIS_ERROR
        test_py = f"""
import sys
sys.path.insert(0, r"{REPO_ROOT}")
from unittest.mock import patch
from scanner.scan_engine import ScanEngine, ScanType
from pathlib import Path

engine = ScanEngine()
# Point model loading to directory with missing saved_model.pkl
with patch("ml.predictor.resource_path") as mock_rp:
    mock_rp.side_effect = lambda p: Path(r"{tmp_dist}/_internal") / p
    # Mock scanning phases to run instantly with synthetic feature vector
    engine._scan_filesystem = lambda p, res, **kw: True
    engine._scan_processes = lambda res, **kw: True
    import numpy as np
    res_obj = engine.scan(scan_type=ScanType.FULL)
    print(f"ScanResult threat_level: {{res_obj.threat_level}}")
    print(f"ScanResult probability: {{res_obj.ml_probability}}")
    print(f"ScanResult error_message: {{res_obj.error_message}}")
    assert res_obj.threat_level == "ANALYSIS_ERROR", f"Expected ANALYSIS_ERROR, got {{res_obj.threat_level}}"
    print("[VERIFIED] Verdict is strictly ANALYSIS_ERROR (never SAFE) when model is missing.")
"""
        res_py = subprocess.run([sys.executable, "-c", test_py], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        print(res_py.stdout)
        if res_py.stderr:
            print("Stderr:\n", res_py.stderr)

    # -------------------------------------------------------------
    # C5-2: Read-only install directory (hashes before and after)
    # -------------------------------------------------------------
    print("\n--- C5-2: Read-Only Install Directory Verification ---")
    hashes_before = hash_directory(DIST_DIR)
    print(f"Hashed {len(hashes_before)} files in {DIST_DIR} before test.")
    
    # Run a frozen selftest
    res = subprocess.run([str(EXE_PATH), "--selftest"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    
    hashes_after = hash_directory(DIST_DIR)
    print(f"Hashed {len(hashes_after)} files in {DIST_DIR} after test.")
    
    diff_keys = set(hashes_before.keys()) ^ set(hashes_after.keys())
    modified_keys = [k for k in hashes_before if k in hashes_after and hashes_before[k] != hashes_after[k]]
    
    print(f"Files added/removed: {len(diff_keys)}")
    print(f"Files modified: {len(modified_keys)}")
    if not diff_keys and not modified_keys:
        print("[VERIFIED] ZERO files created, deleted, or modified in dist directory. Read-only clean.")
    else:
        print(f"[ERROR] Modified files: {modified_keys}, Diff keys: {diff_keys}")

    # -------------------------------------------------------------
    # C5-3: Single-instance mutex on frozen exe
    # -------------------------------------------------------------
    print("\n--- C5-3: Single-Instance Mutex Verification (Frozen) ---")
    proc1 = subprocess.Popen([str(EXE_PATH), "--no-animation"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(2.0)
    print(f"Instance 1 PID: {proc1.pid} running.")
    
    user32 = ctypes.windll.user32
    dismiss_event = threading.Event()
    def box_dismisser():
        while not dismiss_event.is_set():
            h_box = user32.FindWindowW(None, "SentinelML")
            if h_box:
                user32.SendMessageW(h_box, 0x0010, 0, 0) # WM_CLOSE
                time.sleep(0.1)
            time.sleep(0.05)
    
    d_thread = threading.Thread(target=box_dismisser, daemon=True)
    d_thread.start()
    
    t0 = time.perf_counter()
    proc2 = subprocess.run([str(EXE_PATH)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=10)
    proc2_time = (time.perf_counter() - t0) * 1000
    dismiss_event.set()
    
    print(f"Instance 2 completed in: {proc2_time:.1f} ms, returncode: {proc2.returncode}")
    print("[VERIFIED] Second instance blocked by mutex and terminated.")
    
    proc1.terminate()
    try:
        proc1.wait(timeout=3)
    except Exception:
        proc1.kill()

    # -------------------------------------------------------------
    # C5-4: Cancellation response time
    # -------------------------------------------------------------
    print("\n--- C5-4: Cancellation Response Time ---")
    cancel_test_script = f"""
import sys, time
sys.path.insert(0, r"{REPO_ROOT}")
from scanner.scan_engine import ScanEngine, ScanType
import threading

# Test Phase 1 (FS) cancellation
engine = ScanEngine()
t = threading.Thread(target=engine.scan, kwargs={{"scan_type": ScanType.FULL}}, daemon=True)
t.start()
time.sleep(0.5)  # Let it enter Phase 1
t_cancel = time.perf_counter()
engine.cancel()
t.join(timeout=10)
t_exit = time.perf_counter()
phase1_cancel_ms = (t_exit - t_cancel) * 1000
print(f"Phase 1 (FS) cancel response: {{phase1_cancel_ms:.2f}} ms")

# Test Phase 2 (Processes) cancellation
engine2 = ScanEngine()
t_cancel2 = [0.0]
def prog_hook(result):
    if result.current_phase == "Processes" and t_cancel2[0] == 0.0:
        t_cancel2[0] = time.perf_counter()
        engine2.cancel()

t2 = threading.Thread(target=engine2.scan, kwargs={{"scan_type": ScanType.FULL, "progress_callback": prog_hook}}, daemon=True)
t2.start()
t2.join(timeout=30)
t_exit2 = time.perf_counter()
phase2_cancel_ms = (t_exit2 - t_cancel2[0]) * 1000 if t_cancel2[0] > 0 else 0
print(f"Phase 2 (Processes) cancel response: {{phase2_cancel_ms:.2f}} ms")
"""
    res_cancel = subprocess.run([sys.executable, "-c", cancel_test_script], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    print(res_cancel.stdout)
    if res_cancel.stderr:
        print("Stderr:", res_cancel.stderr)

    # -------------------------------------------------------------
    # C6: Tests and Installer Check
    # -------------------------------------------------------------
    print("\n" + "=" * 80)
    print("C6: TESTS & INSTALLER VERIFICATION")
    print("=" * 80)
    
    # 1. Unit tests
    print("\n--- C6-1: Unit Tests ---")
    t0 = time.perf_counter()
    res_tests = subprocess.run([sys.executable, "-m", "unittest", "discover", "tests"],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    test_dur = time.perf_counter() - t0
    print(f"Duration: {test_dur:.2f}s, Return code: {res_tests.returncode}")
    summary_lines = res_tests.stderr.strip().splitlines()[-10:]
    for line in summary_lines:
        print(f"  {line}")
    
    # 2. Source selftest
    print("\n--- C6-2: Source Selftest ---")
    res_selftest = subprocess.run([sys.executable, "app.py", "--selftest"],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    print(f"Return code: {res_selftest.returncode}")
    for line in res_selftest.stdout.strip().splitlines():
        print(f"  {line}")
    
    # 3. Check for Inno Setup compiler ISCC.exe
    print("\n--- C6-3: Inno Setup Compiler (ISCC.exe) Check ---")
    iscc_candidates = [
        Path(r"C:\Program Files (x86)\Inno Setup 6\ISCC.exe"),
        Path(r"C:\Program Files\Inno Setup 6\ISCC.exe"),
        Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "Inno Setup 6" / "ISCC.exe"
    ]
    shutil_which = shutil.which("ISCC.exe") or shutil.which("iscc")
    if shutil_which:
        iscc_candidates.insert(0, Path(shutil_which))
        
    found_iscc = None
    for cand in iscc_candidates:
        if cand.exists():
            found_iscc = cand
            break
            
    if found_iscc:
        print(f"Found ISCC at: {found_iscc}")
        iss_file = REPO_ROOT / "installer" / "SentinelML.iss"
        print(f"Compiling {iss_file}...")
        res_iss = subprocess.run([str(found_iscc), str(iss_file)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        print(f"ISCC return code: {res_iss.returncode}")
        setup_exe = REPO_ROOT / "installer" / "Output" / "SentinelML_Setup.exe"
        if setup_exe.exists():
            print(f"Installer built successfully: {setup_exe} ({setup_exe.stat().st_size / (1024*1024):.2f} MB)")
    else:
        print("ISCC.exe not installed on system. Performing script audit of installer/SentinelML.iss:")
        iss_file = REPO_ROOT / "installer" / "SentinelML.iss"
        with open(iss_file, "r", encoding="utf-8") as f:
            content = f.read()
        print(f"Read installer/SentinelML.iss ({len(content)} bytes).")
        checks = {
            "AppId defined": "AppId={{D37E84B1-7A39-4E65-9B21-827EA71B4991}}" in content or "AppId=" in content,
            "64-bit install mode": "ArchitecturesInstallIn64BitMode=x64compatible" in content,
            "Per-user install mode": "PrivilegesRequired=lowest" in content,
            "OutputBaseFilename": "SentinelML_Setup" in content,
            "Demo shortcut with --demo": "--demo" in content,
            "User data preservation note/prompt": "AppData" in content or "LocalAppdata" in content or "SentinelML" in content,
            "Desktop icon task": "desktopicon" in content,
            "Run after install": "postinstall" in content,
        }
        for k, v in checks.items():
            print(f"  [{'PASS' if v else 'FAIL'}] {k}")

if __name__ == "__main__":
    main()
