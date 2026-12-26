with open("gui/pages/dashboard.py", "r", encoding="utf-8", errors="ignore") as f:
    lines = f.readlines()
for i, line in enumerate(lines):
    if "def start_scan" in line or "def _run_scan" in line:
        for j in range(i, min(i+100, len(lines))):
            print(f"{j}: {lines[j].rstrip().encode('ascii', 'ignore').decode('ascii')}")
        break
