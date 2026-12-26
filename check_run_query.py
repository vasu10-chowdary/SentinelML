with open("gui/pages/sentinel_ai_page.py", "r", encoding="utf-8") as f:
    in_run = False
    for line in f:
        if "def _run_query" in line:
            in_run = True
        if in_run:
            print(line.rstrip())
            if "def _on_message_received" in line:
                break
