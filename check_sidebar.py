with open("gui/main_window.py", "r", encoding="utf-8") as f:
    c = f.read()
    idx = c.find("def _build_sidebar")
    print(c[idx:idx+2500].encode("ascii", "ignore").decode())
