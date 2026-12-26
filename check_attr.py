with open("gui/pages/dashboard.py", "r", encoding="utf-8", errors="ignore") as f:
    content = f.read()
    
if "_last_scan_result" in content:
    lines = content.split("\n")
    for i, line in enumerate(lines):
        if "_last_scan_result" in line:
            print(f"{i}: {line.encode('ascii', 'ignore').decode('ascii')}")
else:
    print("NOT FOUND in dashboard.py!")
