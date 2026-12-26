with open("gui/pages/sentinel_ai_page.py", "r", encoding="utf-8", errors="ignore") as f:
    lines = f.readlines()
    for i, line in enumerate(lines):
        if "except Exception" in line or "AI Thread crash" in line or "couldn" in line.lower():
            start = max(0, i-5)
            end = min(len(lines), i+10)
            print(f"--- Found at line {i} ---")
            for j in range(start, end):
                print(f"{j}: {lines[j].rstrip().encode('ascii', 'ignore').decode('ascii')}")
            print()
