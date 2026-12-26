with open("gui/pages/sentinel_ai_page.py", "r", encoding="utf-8") as f:
    if "AI Thread crash" in f.read():
        print("Log hook is present")
    else:
        print("Log hook is MISSING")
