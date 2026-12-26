import os

with open('gui/pages/settings.py', 'r', encoding='utf-8') as f:
    content = f.read()

# I will find where `section("Advanced")` is and insert AI before it.
advanced_pos = content.find('section("Advanced")')

ai_section = """        # -- SentinelAI ----------------------------------------------------
        section("SentinelAI Copilot")
        
        ai_card = ctk.CTkFrame(
            scroll, fg_color=C["panel"], corner_radius=10,
            border_width=1, border_color=C["border"]
        )
        ai_card.grid(row=row_idx[0], column=0, sticky="ew", pady=(0, 8))
        ai_card.grid_columnconfigure(0, weight=1)
        row_idx[0] += 1
        
        ai_txt_col = ctk.CTkFrame(ai_card, fg_color="transparent")
        ai_txt_col.grid(row=0, column=0, sticky="w", padx=18, pady=14)
        ctk.CTkLabel(
            ai_txt_col, text="Enable SentinelAI",
            font=ctk.CTkFont(size=13, weight="bold"),
            text_color=C["white"], anchor="w"
        ).pack(anchor="w")
        ctk.CTkLabel(
            ai_txt_col, text="Security Copilot for explaining ML results",
            font=ctk.CTkFont(size=11),
            text_color=C["muted"], anchor="w"
        ).pack(anchor="w")
        
        ai_cfg = self._config.setdefault("ai", {})
        ai_var = ctk.BooleanVar(value=bool(ai_cfg.get("enabled", True)))
        
        def _on_ai_toggle():
            ai_cfg["enabled"] = ai_var.get()
            import config as cfg
            cfg.save(self._config)
            
            # Re-init AI in background
            if hasattr(self._main_window, 'ai_copilot'):
                self._main_window.ai_copilot.config = ai_cfg
                import threading
                threading.Thread(target=self._main_window.ai_copilot.initialize, daemon=True).start()
                
        ctk.CTkSwitch(
            ai_card, text="", command=_on_ai_toggle, variable=ai_var,
            onvalue=True, offvalue=False,
            progress_color=C["blue"]
        ).grid(row=0, column=1, padx=22)

"""

if "section(\"SentinelAI Copilot\")" not in content:
    content = content[:advanced_pos] + ai_section + content[advanced_pos:]

with open('gui/pages/settings.py', 'w', encoding='utf-8') as f:
    f.write(content)
