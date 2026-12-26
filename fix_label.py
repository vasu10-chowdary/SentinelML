with open("gui/dashboard_3d.py", "r", encoding="utf-8") as f:
    c = f.read()

c = c.replace('label_text = self.visual_substate if self.visual_substate else "INITIALIZING"', 'label_text = self.visual_substate if self.visual_substate else "SENTINELML ANALYSIS INITIALIZING"')

with open("gui/dashboard_3d.py", "w", encoding="utf-8") as f:
    f.write(c)
print("Patched dashboard_3d.py label_text")
