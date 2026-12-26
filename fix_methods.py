with open("gui/pages/dashboard.py", "r", encoding="utf-8") as f:
    c = f.read()

c = c.replace("def on_scan_complete(", "def _on_scan_complete(")
c = c.replace("def on_scan_progress(", "def _update_scan_progress(")

with open("gui/pages/dashboard.py", "w", encoding="utf-8") as f:
    f.write(c)
print("Fixed method names")
