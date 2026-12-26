with open("gui/pages/dashboard.py", "r", encoding="utf-8", errors="ignore") as f:
    lines = f.readlines()

new_lines = []
for i, line in enumerate(lines):
    new_lines.append(line)
    if line.strip() == "self._scans_completed += 1":
        new_lines.append("\n        if scan_result:\n            self._last_scan_result = scan_result\n")

with open("gui/pages/dashboard.py", "w", encoding="utf-8") as f:
    f.writelines(new_lines)
