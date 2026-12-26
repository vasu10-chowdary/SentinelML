with open("gui/pages/dashboard.py", "r", encoding="utf-8") as f:
    c = f.read()
    idx = c.find("def _run_scan_thread")
    print(c[idx:idx+2500].encode("ascii", "ignore").decode())
