with open("gui/pages/dashboard.py", "r", encoding="utf-8", errors="ignore") as f:
    lines = f.readlines()
for i, line in enumerate(lines):
    if "def _on_scan_error" in line or "def _on_scan_complete" in line or "self.after(0, self._on_scan_error" in line:
        for j in range(max(0, i-2), min(i+8, len(lines))):
            print(f"{j}: {lines[j].rstrip().encode('ascii', 'ignore').decode('ascii')}")
        print("---")
