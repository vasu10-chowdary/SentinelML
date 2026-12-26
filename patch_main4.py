import os

filepath = "gui/main_window.py"
with open(filepath, "r", encoding="utf-8") as f:
    content = f.read()

target = 'self._show_page("dashboard")'
if content.count(target) == 1 and "sentinel_ai" not in content.split(target)[1][:100]:
    content = content.replace(target, target + '\n        self.after(1000, lambda: self._show_page("sentinel_ai"))')
    print("Patched main window.")

with open(filepath, "w", encoding="utf-8") as f:
    f.write(content)
