import os

filepath = "gui/main_window.py"
with open(filepath, "r", encoding="utf-8") as f:
    content = f.read()

target = """        # -- Show dashboard on startup -------------------------------------
        self._show_page("dashboard")"""

new_target = """        # -- Show dashboard on startup -------------------------------------
        self._show_page("dashboard")
        self.after(1000, lambda: self._show_page("sentinel_ai"))"""

if target in content:
    content = content.replace(target, new_target)
    print("Replaced main_window startup page call.")

with open(filepath, "w", encoding="utf-8") as f:
    f.write(content)
