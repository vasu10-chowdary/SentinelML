with open("gui/pages/threats.py", "r", encoding="utf-8") as f:
    c = f.read()

injection = """        self.canvas.pack(fill="both", expand=True)
        self.canvas.bind("<Configure>", lambda e: self.draw_investigation_canvas(col))
"""
c = c.replace('        self.canvas.pack(fill="both", expand=True)', injection)

with open("gui/pages/threats.py", "w", encoding="utf-8") as f:
    f.write(c)
print("Patched threats.py Configure event")
