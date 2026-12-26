with open("gui/pages/sentinel_ai_page.py", "r", encoding="utf-8") as f:
    for i, line in enumerate(f.readlines()[50:65]):
        print(f"{i+50}: {repr(line)}")
