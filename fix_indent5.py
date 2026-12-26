lines = []
with open("gui/pages/sentinel_ai_page.py", "r", encoding="utf-8") as f:
    lines = f.readlines()

lines[56] = "        self.after(50, self._animate_ai_core)\n"

# Add auto-trigger cleanly
lines.insert(57, "        self.after(2000, lambda: self._run_query('Hello SentinelAI. Reply with exactly: AI_TEST_OK'))\n")

with open("gui/pages/sentinel_ai_page.py", "w", encoding="utf-8") as f:
    f.writelines(lines)
