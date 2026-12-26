with open("gui/pages/dashboard.py", "r", encoding="utf-8", errors="ignore") as f:
    lines = f.readlines()
for i in range(270, 342):
    if i < len(lines):
        print(f"{i}: {lines[i].rstrip().encode('ascii', 'ignore').decode('ascii')}")
