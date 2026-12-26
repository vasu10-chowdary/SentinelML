lines = []
with open("gui/pages/sentinel_ai_page.py", "r", encoding="utf-8") as f:
    lines = f.readlines()

for i, line in enumerate(lines):
    if line.startswith("        self.after(50, self._animate_ai_core)"):
        lines.insert(i + 1, "        self.after(2000, lambda: self._run_query('Hello SentinelAI. Reply with exactly: AI_TEST_OK'))\n")
        break

with open("gui/pages/sentinel_ai_page.py", "w", encoding="utf-8") as f:
    f.writelines(lines)
