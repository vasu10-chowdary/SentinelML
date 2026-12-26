with open("gui/pages/dashboard.py", "r", encoding="utf-8", errors="ignore") as f:
    lines = f.readlines()
for i, line in enumerate(lines):
    if "_create_action_panel" in line:
        start = max(0, i - 5)
        for j in range(start, start + 80):
            if j < len(lines):
                print(f"{j}: {lines[j].rstrip()}")
        break
