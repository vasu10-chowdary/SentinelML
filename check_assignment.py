with open("gui/pages/dashboard.py", "r", encoding="utf-8", errors="ignore") as f:
    for i, line in enumerate(f.readlines()):
        if "_last_scan_result" in line:
            print(f"{i}: {line.rstrip().encode('ascii', 'ignore').decode('ascii')}")
