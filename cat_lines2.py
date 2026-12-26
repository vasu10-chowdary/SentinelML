with open("gui/pages/sentinel_ai_page.py", "r", encoding="utf-8") as f:
    for i, line in enumerate(f.readlines()[295:310]):
        print(f"{i+295}: {repr(line)}")
