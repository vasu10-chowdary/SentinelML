with open("gui/pages/dashboard.py", "r", encoding="utf-8", errors="ignore") as f:
    lines = f.readlines()
for i, line in enumerate(lines):
    if "_last_scan_result" in line or "Threats" in line or "def _on_scan_complete" in line or "ScanState" in line or "def _update_threat_log" in line:
        print(f"{i}: {line.rstrip().encode('ascii', 'ignore').decode('ascii')}")
