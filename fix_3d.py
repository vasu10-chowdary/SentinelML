with open("gui/dashboard_3d.py", "r", encoding="utf-8") as f:
    c = f.read()

c = c.replace("elif self.state == \"SCANNING\":", "elif self.state in (\"SCANNING\", \"INITIALIZING\"):")

with open("gui/dashboard_3d.py", "w", encoding="utf-8") as f:
    f.write(c)
print("Patched dashboard_3d.py SCANNING logic")
