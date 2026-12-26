with open("gui/pages/dashboard.py", "r", encoding="utf-8") as f:
    c = f.read()

idx = c.find("def _on_scan(")
idx2 = c.find("def _run_scan_thread", idx)
print(c[idx:idx2].encode("ascii", "ignore").decode())
