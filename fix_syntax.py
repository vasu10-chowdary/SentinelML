with open("gui/pages/dashboard.py", "r", encoding="utf-8") as f:
    c = f.read()

import re
bad = r'ctk\.CTkLabel\(self\.ml_panel\.content, text=".*?\.join\(flow_lines\)'
replacement = 'ctk.CTkLabel(self.ml_panel.content, text=chr(10).join(flow_lines)'
c = re.sub(bad, replacement, c, flags=re.DOTALL)

with open("gui/pages/dashboard.py", "w", encoding="utf-8") as f:
    f.write(c)

print("Fixed newline issue")
