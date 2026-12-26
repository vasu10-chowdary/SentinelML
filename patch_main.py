import os

filepath = "gui/main_window.py"
with open(filepath, "r", encoding="utf-8") as f:
    content = f.read()

target = """        # 5. Show default page
        self._show_page("dashboard")"""

new_target = """        # 5. Show default page
        self._show_page("dashboard")
        
        # Auto-switch for diagnostics
        self.after(1000, lambda: self._show_page("sentinel_ai"))"""

if target in content and "Auto-switch" not in content:
    content = content.replace(target, new_target)
    print("Added auto-switch to main_window")

with open(filepath, "w", encoding="utf-8") as f:
    f.write(content)
