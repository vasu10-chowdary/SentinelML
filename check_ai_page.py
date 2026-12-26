with open("gui/pages/sentinel_ai_page.py", "r", encoding="utf-8", errors="ignore") as f:
    lines = f.readlines()
for i in range(200, 235):
    if i < len(lines):
        print(f"{i}: {lines[i].rstrip().encode('ascii', 'ignore').decode('ascii')}")
