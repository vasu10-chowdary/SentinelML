with open("gui/pages/sentinel_ai_page.py", "r", encoding="utf-8") as f:
    c = f.read()
c = c.replace("self.after(50, self._animate_ai_core)", "pass")
with open("gui/pages/sentinel_ai_page.py", "w", encoding="utf-8") as f:
    f.write(c)
