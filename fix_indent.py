with open("gui/pages/sentinel_ai_page.py", "r", encoding="utf-8") as f:
    lines = f.readlines()
for i, line in enumerate(lines):
    if "Auto-trigger for diagnostic" in line:
        print(f"{i-2}: {lines[i-2]}")
        print(f"{i-1}: {lines[i-1]}")
        print(f"{i}: {lines[i]}")
        print(f"{i+1}: {lines[i+1]}")
