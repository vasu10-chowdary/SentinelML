with open("gui/pages/sentinel_ai_page.py", "r", encoding="utf-8") as f:
    content = f.read()

import_code = """from tkinter import Canvas\nimport math\nimport time\nimport threading\nimport datetime"""
content = content.replace("import threading\nimport datetime", import_code)

old_build = """        # -- Content Layout ------------------------------------------------
        content = ctk.CTkFrame(self, fg_color="transparent")
        content.grid(row=1, column=0, sticky="nsew", padx=32, pady=(0, 24))
        content.grid_columnconfigure(0, weight=1)
        content.grid_rowconfigure(1, weight=1)

        # Top Buttons
        btn_frame = ctk.CTkFrame(content, fg_color="transparent")
        btn_frame.grid(row=0, column=0, sticky="ew", pady=(0, 16))"""

new_build = """        # -- Content Layout ------------------------------------------------
        content = ctk.CTkFrame(self, fg_color="transparent")
        content.grid(row=1, column=0, sticky="nsew", padx=32, pady=(0, 24))
        content.grid_columnconfigure(0, weight=1)
        content.grid_rowconfigure(2, weight=1)

        # AI Holographic Core
        self.ai_canvas = Canvas(content, height=120, bg="#050810", highlightthickness=0)
        self.ai_canvas.grid(row=0, column=0, sticky="ew", pady=(0, 16))
        self.start_time = time.time()
        self.running = True
        self.after(50, self._animate_ai_core)

        # Top Buttons
        btn_frame = ctk.CTkFrame(content, fg_color="transparent")
        btn_frame.grid(row=1, column=0, sticky="ew", pady=(0, 16))"""

content = content.replace(old_build, new_build)

animation_method = """
    def destroy(self):
        self.running = False
        super().destroy()

    def _animate_ai_core(self):
        if not self.running:
            return
        
        try:
            self.ai_canvas.delete("all")
            w = self.ai_canvas.winfo_width()
            h = self.ai_canvas.winfo_height()
            if w > 100:
                cx, cy = w/2, h/2
                elapsed = time.time() - self.start_time
                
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
        except:
            pass
            
        self.after(50, self._animate_ai_core)
"""

# Append animation method to class
content = content.replace("    # -- UI Updates ----------------------------------------------------", animation_method + "\n    # -- UI Updates ----------------------------------------------------")

with open("gui/pages/sentinel_ai_page.py", "w", encoding="utf-8") as f:
    f.write(content)
print("SentinelAI Holographic core injected!")
