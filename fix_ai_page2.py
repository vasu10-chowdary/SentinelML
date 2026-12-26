lines = []
with open("gui/pages/sentinel_ai_page.py", "r", encoding="utf-8") as f:
    lines = f.readlines()

for i, line in enumerate(lines):
    if "self.after(2000, lambda: self._run_query" in line:
        lines[i] = "        self.after(15000, lambda: self._run_query('Hello SentinelAI. Reply with exactly: AI_TEST_OK'))\n"

with open("gui/pages/sentinel_ai_page.py", "w", encoding="utf-8") as f:
    f.writelines(lines)
