lines = []
with open("gui/pages/sentinel_ai_page.py", "r", encoding="utf-8") as f:
    lines = f.readlines()

for i, line in enumerate(lines):
    if "Auto-trigger for diagnostic" in line:
        lines[i] = ""
    if "lambda: self._run_query" in line:
        lines[i] = ""

with open("gui/pages/sentinel_ai_page.py", "w", encoding="utf-8") as f:
    f.writelines(lines)
