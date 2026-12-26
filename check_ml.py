with open("scanner/scan_engine.py", "r", encoding="utf-8") as f:
    c = f.read()
    idx = c.find("def _run_ml_analysis(")
    print(c[idx:idx+2500].encode("ascii", "ignore").decode())
