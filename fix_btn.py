with open("gui/pages/dashboard.py", "r", encoding="utf-8") as f:
    c = f.read()

c = c.replace("command=self.start_scan", "command=self._on_scan")

with open("gui/pages/dashboard.py", "w", encoding="utf-8") as f:
    f.write(c)
print("Fixed command callback")
