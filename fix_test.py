with open("test_dash.py", "r", encoding="utf-8") as f:
    c = f.read()
c = c.replace("dash.on_scan_complete", "dash._on_scan_complete")
with open("test_dash.py", "w", encoding="utf-8") as f:
    f.write(c)
