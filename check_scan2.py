with open("gui/dashboard_3d.py", "r", encoding="utf-8") as f:
    c = f.read()
    idx = c.find("elif self.state == ")
    print(c[idx:idx+500].encode("ascii", "ignore").decode())
