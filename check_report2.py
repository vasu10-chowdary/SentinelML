with open("gui/pages/dashboard.py", "r", encoding="utf-8") as f:
    c = f.read()
    idx = c.find("def _do_generate_report")
    print(c[idx:idx+1000].encode("ascii", "ignore").decode())
