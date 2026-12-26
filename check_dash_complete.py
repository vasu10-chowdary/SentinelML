with open("gui/pages/dashboard.py", "r", encoding="utf-8", errors="ignore") as f:
    lines = f.readlines()
for i in range(365, 385):
    print(f"{i}: {lines[i].rstrip().encode('ascii', 'ignore').decode('ascii')}")
