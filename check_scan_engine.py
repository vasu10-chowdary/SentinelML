with open("scanner/scan_engine.py", "r", encoding="utf-8") as f:
    for i, line in enumerate(f):
        if "progress_callback(" in line or "ANALYZING" in line:
            print(f"{i}: {line.strip()}")
