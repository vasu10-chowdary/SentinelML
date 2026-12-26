with open("gui/pages/sentinel_ai_page.py", "r", encoding="utf-8") as f:
    for i, line in enumerate(f.readlines()):
        if "print(" in line:
            print(f"Line {i+1}: {line.strip()}")
