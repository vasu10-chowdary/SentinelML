with open("gui/pages/dashboard.py", "r", encoding="utf-8") as f:
    c = f.read()

c = "from gui.dashboard_3d import Dashboard3DCore\n" + c

with open("gui/pages/dashboard.py", "w", encoding="utf-8") as f:
    f.write(c)
print("Import added")
