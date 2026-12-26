with open("gui/main_window.py", "r", encoding="utf-8") as f:
    content = f.read()

target = """        # -- Show dashboard on startup -------------------------------------
        self._show_page("dashboard")"""

new_target = """        # -- Show dashboard on startup -------------------------------------
        self._show_page("dashboard")
        self.after(5000, lambda: self._show_page("sentinel_ai"))"""

content = content.replace(target, new_target)
with open("gui/main_window.py", "w", encoding="utf-8") as f:
    f.write(content)
