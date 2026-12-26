with open("gui/pages/dashboard.py", "r", encoding="utf-8") as f:
    c = f.read()
    idx = c.find("def _update_scan_progress")
    idx2 = c.find("def _on_scan_complete", idx)
    print(c[idx:idx2].encode("ascii", "ignore").decode())
