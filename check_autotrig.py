with open("gui/pages/sentinel_ai_page.py", "r", encoding="utf-8", errors="ignore") as f:
    content = f.read()

if "_run_query" in content and "lambda" in content:
    print("WARNING: auto-trigger may still be present")
    for i, line in enumerate(content.split("\n")):
        if "_run_query" in line and "lambda" in line:
            print(f"  {i}: {line.encode('ascii', 'ignore').decode('ascii')}")
else:
    print("OK: No auto-trigger in sentinel_ai_page.py")
