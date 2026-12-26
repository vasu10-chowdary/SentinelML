import sys, os, json, time, logging
sys.path.insert(0, ".")
logging.basicConfig(level=logging.WARNING)

localappdata = os.environ.get("LOCALAPPDATA")
config_path = os.path.join(localappdata, "SentinelML", ".sentinelml_v2.json")
with open(config_path, "r", encoding="utf-8") as f:
    cfg = json.load(f)

print("=== STEP C: SentinelAI before any scan ===")
from ai.sentinel_ai import SentinelAI
copilot = SentinelAI(cfg.get("ai", {}))
copilot.initialize()
print(f"AI Status: {copilot.status}")

if copilot.status == "READY":
    result = copilot.ask("Explain my latest scan", scan_result=None)
    print(f"Response:\n{result[:400]}")
else:
    print(f"AI unavailable: {copilot.status_detail}")

print()
print("=== STEP D: Running a REAL scan ===")
from scanner.scan_engine import ScanEngine, ScanType

t0 = time.time()

def progress_cb(scan_result):
    print(f"  Progress: state={scan_result.state.value}, files={scan_result.files_inspected}, procs={scan_result.processes_analyzed}")

engine = ScanEngine()
result_scan = engine.scan(ScanType.QUICK, progress_callback=progress_cb)
elapsed = time.time() - t0

print(f"\nScan completed in {elapsed:.1f}s")
print(f"  state:             {result_scan.state.value}")
print(f"  ml_executed:       {result_scan.ml_executed}")
print(f"  ml_probability:    {result_scan.ml_probability:.4f}")
print(f"  threat_level:      {result_scan.threat_level}")
print(f"  files_inspected:   {result_scan.files_inspected}")
print(f"  processes_analyzed:{result_scan.processes_analyzed}")
print(f"  was_successful:    {result_scan.was_successful()}")

features = getattr(result_scan, "_features", None)
if features is not None:
    print(f"  features shape:    {features.shape}")
    f = features[0].tolist()
    NAMES = ["total_processes","suspicious_process_count","avg_entropy","max_entropy",
             "high_entropy_region_count","malfind_injection_count","crypto_dll_count",
             "cmd_vssadmin_count","network_connection_count","unique_external_ips",
             "file_handle_count","registry_handle_count","orphan_process_count",
             "powershell_process_count","unsigned_module_count","suspicious_mutex_count",
             "abnormal_privilege_count","suspicious_thread_count","defender_tampering_count"]
    print("  features:")
    for n, v in zip(NAMES, f):
        print(f"    {n}: {v:.2f}")
else:
    print("  WARNING: _features not set on result")
