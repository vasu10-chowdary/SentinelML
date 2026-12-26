with open("gui/pages/threats.py", "r", encoding="utf-8-sig") as f:
    content = f.read()
    print("Length:", len(content))
    lines = content.split("\n")
    for i, line in enumerate(lines):
        if "_last_scan_result" in line or "dashboard" in line:
            print(f"{i+1}: {line}")
