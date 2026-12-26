import os
import sys
import json
import argparse
import ctypes
from ctypes import wintypes
from pathlib import Path

# Ensure project root is in sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

import joblib
from scanner.scan_engine import ScanEngine, ScanType
from scanner.live_scanner import FEATURE_NAMES
from utils.paths import resource_path

def get_token_elevation_info():
    is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
    token_elevated = "Unknown"
    token_type = "Unknown"
    
    try:
        advapi32 = ctypes.windll.advapi32
        kernel32 = ctypes.windll.kernel32
        
        TOKEN_QUERY = 0x0008
        TokenElevationType = 18
        TokenElevation = 20
        
        h_process = kernel32.GetCurrentProcess()
        h_token = wintypes.HANDLE()
        
        if advapi32.OpenProcessToken(h_process, TOKEN_QUERY, ctypes.byref(h_token)):
            # Check TokenElevation (is it actually running elevated?)
            elevation = wintypes.DWORD()
            ret_len = wintypes.DWORD()
            if advapi32.GetTokenInformation(h_token, TokenElevation, ctypes.byref(elevation), ctypes.sizeof(elevation), ctypes.byref(ret_len)):
                token_elevated = bool(elevation.value != 0)
            
            # Check TokenElevationType (Default=1, Full=2, Limited=3)
            elev_type = wintypes.DWORD()
            if advapi32.GetTokenInformation(h_token, TokenElevationType, ctypes.byref(elev_type), ctypes.sizeof(elev_type), ctypes.byref(ret_len)):
                types_map = {1: "Default (1)", 2: "Full/Elevated (2)", 3: "Limited/Filtered (3)"}
                token_type = types_map.get(elev_type.value, str(elev_type.value))
                
            kernel32.CloseHandle(h_token)
    except Exception as e:
        token_type = f"Error querying token: {e}"
        
    return {
        "is_admin": is_admin,
        "token_elevated": token_elevated,
        "token_type": token_type
    }

def main():
    parser = argparse.ArgumentParser(description="SentinelML Full Scan Comparison Tool")
    parser.add_argument("--out", type=str, default="scan_output.json", help="Path to write output JSON")
    args = parser.parse_args()

    elev_info = get_token_elevation_info()
    print("=" * 70)
    print("SENTINELML SCAN COMPARISON TOOL")
    print("=" * 70)
    print(f"IsUserAnAdmin():   {elev_info['is_admin']}")
    print(f"Token Elevated:    {elev_info['token_elevated']}")
    print(f"Token Type:        {elev_info['token_type']}")
    print("-" * 70)
    print("Running full ScanEngine QUICK scan...")

    engine = ScanEngine()
    result = engine.scan(ScanType.QUICK)

    print(f"Scan Finished. State: {result.state}, Threat: {result.threat_level}, Prob: {result.ml_probability:.4f}")

    # Gather feature vector
    raw_features = getattr(result, "_features", [])
    import numpy as np
    if isinstance(raw_features, np.ndarray):
        flat = raw_features.flatten()
    else:
        flat = np.array(raw_features).flatten()
    features_by_name = {}
    for i, name in enumerate(FEATURE_NAMES):
        val = flat[i] if i < len(flat) else 0.0
        features_by_name[name] = float(val)

    # Get visibility / denial stats
    proc_visibility = {}
    if hasattr(engine, "_process_scanner"):
        proc_visibility = engine._process_scanner.get_visibility()

    output_data = {
        "environment": elev_info,
        "threat_level": result.threat_level,
        "probability": float(result.ml_probability),
        "state": str(result.state),
        "denied_process_count": proc_visibility.get("denied", 0),
        "total_process_count": proc_visibility.get("total", 0),
        "filesystem_access_denied": result.access_denied,
        "crypto_dll_count": features_by_name.get("crypto_dll_count", 0.0),
        "files_sampled_for_entropy": proc_visibility.get("files_sampled_entropy", 0),
        "files_inspected_filesystem": result.files_inspected,
        "directories_inspected_filesystem": result.directories_inspected,
        "features": features_by_name
    }

    out_path = Path(args.out).resolve()
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(output_data, f, indent=2)

    print(f"Results written to: {out_path}")
    print("=" * 70)

if __name__ == "__main__":
    main()
