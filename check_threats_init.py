with open("gui/pages/threats.py", "r", encoding="utf-8", errors="ignore") as f:
    lines = f.readlines()
for i in range(40, 70):
    if i < len(lines):
        print(f"{i}: {lines[i].rstrip().encode('ascii', 'ignore').decode('ascii')}")
