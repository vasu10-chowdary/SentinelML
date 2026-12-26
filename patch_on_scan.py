with open("gui/pages/dashboard.py", "r", encoding="utf-8") as f:
    c = f.read()

injection = """        self._scan_btn.configure(text=" Scanning", state="disabled")
        
        if hasattr(self, 'core'):
            self.core.set_state("INITIALIZING")
"""
c = c.replace('        self._scan_btn.configure(text=" Scanning", state="disabled")', injection)

with open("gui/pages/dashboard.py", "w", encoding="utf-8") as f:
    f.write(c)
print("Patched _on_scan")
