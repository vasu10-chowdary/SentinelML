lines = []
with open("gui/pages/sentinel_ai_page.py", "r", encoding="utf-8") as f:
    lines = f.readlines()

new_lines = []
for line in lines:
    if line.strip() == "":
        new_lines.append(line)
    elif line.startswith("        ") and line.strip() == "self.after(50, self._animate_ai_core)":
        new_lines.append(line)
    elif line.startswith("        ") and len(line.strip()) == 0:
        pass
    else:
        new_lines.append(line)

with open("gui/pages/sentinel_ai_page.py", "w", encoding="utf-8") as f:
    f.writelines(new_lines)
