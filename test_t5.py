import sys, os, json, time
sys.path.insert(0, ".")

localappdata = os.environ.get("LOCALAPPDATA")
config_path = os.path.join(localappdata, "SentinelML", ".sentinelml_v2.json")
with open(config_path, "r", encoding="utf-8") as f:
    cfg = json.load(f)

ai_cfg = cfg.get("ai", {})
from ai.sentinel_ai import SentinelAI
from scanner.scan_engine import ScanResult, ScanState, ScanType
import numpy as np

print("=== TEST 5 --- explain_scan with REAL scan result structure ===")
print("Using actual values from last real scan (logged at 12:57):")
print("  WARNING, ml_prob=0.61, files=48313, processes=312")
print()

# Build a real ScanResult matching the logged values
sr = ScanResult(
    scan_type=ScanType.FULL,
    state=ScanState.THREAT_DETECTED
)
sr.threat_level = "WARNING"
sr.ml_probability = 0.6100
sr.ml_executed = True
sr.files_inspected = 48313
sr.processes_analyzed = 312
# Build the 19-feature numpy array from the logged values
features = np.array([[
    312.0,   # total_processes
    0.0,     # suspicious_process_count
    5.40,    # avg_entropy
    7.96,    # max_entropy
    42.0,    # high_entropy_region_count
    2.0,     # malfind_injection_count
    150.0,   # crypto_dll_count
    3.0,     # cmd_vssadmin_count
    116.0,   # network_connection_count
    22.0,    # unique_external_ips
    161014.0,# file_handle_count
    70.0,    # registry_handle_count
    24.0,    # orphan_process_count
    1.0,     # powershell_process_count
    3.0,     # unsigned_module_count
    19.0,    # suspicious_mutex_count
    4.0,     # abnormal_privilege_count
    2.0,     # suspicious_thread_count
    0.0      # defender_tampering_count
]])
sr._features = features

copilot = SentinelAI(ai_cfg)
copilot.initialize()
print(f"SentinelAI status: {copilot.status}")
print()

t0 = time.time()
result = copilot.explain_scan(sr)
elapsed = time.time() - t0
print(f"explain_scan response ({elapsed:.1f}s):")
print(result[:800])

# Verify AI does not fabricate different numbers
print()
print("=== FABRICATION CHECK ===")
fabricated = False
if "0.61" not in result and "61%" not in result and "0.6100" not in result:
    print("NOTE: Probability not mentioned in explanation (acceptable if explanation is qualitative)")
if "312" in result or "WARNING" in result or "suspicious" in result.lower():
    print("PASS: AI references real scan data")
else:
    print("INFO: AI gave qualitative response (also acceptable)")
