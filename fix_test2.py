with open("test_dash.py", "r", encoding="utf-8") as f:
    c = f.read()

c = c.replace("dash._on_scan_complete(FakeRes())", 'dash._on_scan_complete("SAFE", 0.05, FakeRes())')

with open("test_dash.py", "w", encoding="utf-8") as f:
    f.write(c)
