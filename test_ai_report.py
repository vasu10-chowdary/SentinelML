import sys, os, json, time, logging
sys.path.insert(0, ".")
logging.basicConfig(level=logging.WARNING)

localappdata = os.environ.get("LOCALAPPDATA")
config_path = os.path.join(localappdata, "SentinelML", ".sentinelml_v2.json")
with open(config_path, "r", encoding="utf-8") as f:
    cfg = json.load(f)

from scanner.scan_engine import ScanEngine, ScanType, ScanResult, ScanState
from ai.sentinel_ai import SentinelAI
import numpy as np

# Reconstruct the actual scan result from the verified logged values
sr = ScanResult(scan_type=ScanType.QUICK, state=ScanState.THREAT_DETECTED)
sr.ml_executed = True
sr.ml_probability = 0.6100
sr.threat_level = "WARNING"
sr.files_inspected = 48451
sr.directories_inspected = 0
sr.processes_analyzed = 322
sr.elapsed_seconds = 70.2
sr._features = np.array([[
    322.0, 0.0, 5.40, 7.96, 42.0, 2.0, 161.0, 3.0,
    136.0, 23.0, 179701.0, 75.0, 24.0, 3.0, 3.0, 19.0, 5.0, 2.0, 0.0
]])

print("=== STEP G: SentinelAI 'Explain my latest scan' with real scan result ===")
copilot = SentinelAI(cfg.get("ai", {}))
copilot.initialize()
print(f"AI Status: {copilot.status} / Model: {copilot.provider.get_name() if copilot.provider else 'none'}")
print()

t0 = time.time()
response = copilot.ask("Explain my latest scan", scan_result=sr)
elapsed = time.time() - t0
print(f"Response ({elapsed:.1f}s):")
print(response[:600])

print()
print("=== STEP H: Incident report content from _last_scan_result ===")
# Reproduce what _do_generate_report would write
import datetime, socket, platform
report = f"SENTINELML V2 INCIDENT REPORT\n===============================\n"
report += f"Timestamp: {datetime.datetime.now().isoformat()}\n"
report += f"Hostname: {socket.gethostname()}\nPlatform: {platform.system()} {platform.release()}\n\n"

report += f"SCAN STATISTICS\n---------------\n"
report += f"Scan State: {sr.state.value}\n"
report += f"Files Inspected: {sr.files_inspected}\n"
report += f"Processes Analyzed: {sr.processes_analyzed}\n"
report += f"Duration: {sr.elapsed_seconds:.2f} seconds\n\n"
report += f"ANALYSIS RESULTS\n----------------\n"
report += f"Threat Level: {sr.threat_level}\n"
report += f"ML Executed: {sr.ml_executed}\n"
report += f"ML Probability (malicious): {sr.ml_probability:.4f}\n"

f_list = sr._features[0].tolist()
NAMES = ["total_processes","suspicious_process_count","avg_entropy","max_entropy",
         "high_entropy_region_count","malfind_injection_count","crypto_dll_count",
         "cmd_vssadmin_count","network_connection_count","unique_external_ips",
         "file_handle_count","registry_handle_count","orphan_process_count",
         "powershell_process_count","unsigned_module_count","suspicious_mutex_count",
         "abnormal_privilege_count","suspicious_thread_count","defender_tampering_count"]
report += "\nML FEATURES (19)\n----------------\n"
for n, v in zip(NAMES, f_list):
    report += f"  {n}: {v:.4f}\n"

print(report)
