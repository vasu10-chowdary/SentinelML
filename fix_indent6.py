lines = []
with open("gui/pages/sentinel_ai_page.py", "r", encoding="utf-8") as f:
    lines = f.readlines()

for i, line in enumerate(lines):
    if line == "                self.after(50, self._animate_ai_core)\n":
        lines[i] = "        self.after(50, self._animate_ai_core)\n"

with open("gui/pages/sentinel_ai_page.py", "w", encoding="utf-8") as f:
    f.writelines(lines)
