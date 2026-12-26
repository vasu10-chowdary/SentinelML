with open("gui/pages/dashboard.py", "r", encoding="utf-8") as f:
    c = f.read()

injection = """            self._status_desc.configure(text=progress_text, text_color=C["muted"])
            
            if hasattr(self, 'core'):
                state_upper = scan_result.state.value.upper()
                if state_upper in ("SCANNING", "ANALYZING"):
                    self.core.update_data(scan_result)
                    self.core.set_state(state_upper)
"""

c = c.replace('            self._status_desc.configure(text=progress_text, text_color=C["muted"])', injection)

with open("gui/pages/dashboard.py", "w", encoding="utf-8") as f:
    f.write(c)

print("Patched _update_scan_progress")
