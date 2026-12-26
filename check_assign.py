with open("gui/pages/dashboard.py", "r", encoding="utf-8", errors="ignore") as f:
    content = f.read()

# Search for where _last_scan_result is ASSIGNED/INITIALIZED
import re
lines = content.split("\n")
for i, line in enumerate(lines):
    if "_last_scan_result" in line and ("=" in line or "self" in line):
        stripped = line.strip()
        if not stripped.startswith("#"):
            print(f"{i}: {line.encode('ascii', 'ignore').decode('ascii')}")
