with open("gui/pages/threats.py", "r", encoding="utf-8", errors="ignore") as f:
    lines = f.readlines()
for i, line in enumerate(lines):
    print(f"{i}: {line.rstrip().encode('ascii', 'ignore').decode('ascii')}")
