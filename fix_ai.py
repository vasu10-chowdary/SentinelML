with open("gui/pages/sentinel_ai_page.py", "r", encoding="utf-8") as f:
    c = f.read()

c = c.replace("self.after(50, self._animate_ai_core)", "pass") # remove any old calls if they exist
c = c.replace("pass\n\n        # Top Buttons", "self.after(50, self._animate_ai_core)\n\n        # Top Buttons")

# Now ensure the definition is there
animation_method = """
    def destroy(self):
        self.running = False
        super().destroy()

    def _animate_ai_core(self):
        if not hasattr(self, "running") or not self.running:
            return
        
        try:
            self.ai_canvas.delete("all")
            w = self.ai_canvas.winfo_width()
            h = self.ai_canvas.winfo_height()
            if w > 100:
                cx, cy = w/2, h/2
                elapsed = time.time() - getattr(self, "start_time", time.time())
                
                # Draw rotating data rings
                r1 = 30 + math.sin(elapsed * 2) * 5
                r2 = 45 + math.cos(elapsed * 1.5) * 5
                
                # Central core
                self.ai_canvas.create_oval(cx-r1, cy-r1, cx+r1, cy+r1, outline="#b800ff", width=2, dash=(4, 4))
                self.ai_canvas.create_oval(cx-r2, cy-r2, cx+r2, cy+r2, outline="#00d4ff", width=1, dash=(2, 6))
                
                # Floating data nodes
                for i in range(5):
                    angle = elapsed * (1 + i*0.2) + i * (math.pi*2 / 5)
                    x = cx + math.cos(angle) * r2 * 1.5
                    y = cy + math.sin(angle) * r2 * 0.5
                    self.ai_canvas.create_oval(x-2, y-2, x+2, y+2, fill="#00ff88", outline="")
                    self.ai_canvas.create_line(cx, cy, x, y, fill="#2a3b5c", dash=(2, 4))
        except Exception:
            pass
            
        self.after(50, self._animate_ai_core)
"""
if "def _animate_ai_core" not in c:
    c = c.replace("    # -- UI Updates ----------------------------------------------------", animation_method + "\n    # -- UI Updates ----------------------------------------------------")

with open("gui/pages/sentinel_ai_page.py", "w", encoding="utf-8") as f:
    f.write(c)

print("SentinelAI page animation repaired.")
