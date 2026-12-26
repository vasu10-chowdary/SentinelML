with open("gui/pages/threats.py", "r", encoding="utf-8", errors="ignore") as f:
    lines = f.readlines()
for i, line in enumerate(lines):
    if "_build_report" in line or "dashboard" in line or "_last_scan_result" in line or "def show" in line or "def update" in line:
        print(f"{i}: {line.rstrip().encode('ascii', 'ignore').decode('ascii')}")
