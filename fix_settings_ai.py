with open('gui/pages/settings.py', 'r', encoding='utf-8') as f:
    content = f.read()

# Instead of rewriting the whole settings.py via regex, I'll replace the entire SentinelAI section I added previously.
import re

start_idx = content.find('# -- SentinelAI ----------------------------------------------------')
end_idx = content.find('# -- Advanced ------------------------------------------------------')

if start_idx != -1 and end_idx != -1:
    new_ai_section = """        # -- SentinelAI ----------------------------------------------------
        section("SentinelAI Copilot")
        
        ai_card = ctk.CTkFrame(scroll, fg_color=C["panel"], corner_radius=10, border_width=1, border_color=C["border"])
        ai_card.grid(row=row_idx[0], column=0, sticky="ew", pady=(0, 8))
        ai_card.grid_columnconfigure(0, weight=1)
        row_idx[0] += 1
        
        ai_cfg = self._config.setdefault("ai", {})
        
        # 1. Enable Toggle
        toggle_frame = ctk.CTkFrame(ai_card, fg_color="transparent")
        toggle_frame.pack(fill="x", padx=18, pady=10)
        ctk.CTkLabel(toggle_frame, text="Enable SentinelAI", font=ctk.CTkFont(size=13, weight="bold"), text_color=C["white"]).pack(side="left")
        
        ai_var = ctk.BooleanVar(value=bool(ai_cfg.get("enabled", True)))
        def _on_ai_toggle():
            ai_cfg["enabled"] = ai_var.get()
            import config as cfg
            cfg.save(self._config)
            if hasattr(self._main_window, 'ai_copilot'):
                self._main_window.ai_copilot.config = ai_cfg
                import threading
                threading.Thread(target=self._main_window.ai_copilot.initialize, daemon=True).start()
        ctk.CTkSwitch(toggle_frame, text="", command=_on_ai_toggle, variable=ai_var, onvalue=True, offvalue=False, progress_color=C["blue"]).pack(side="right")
        
        # 2. Provider Selection
        prov_frame = ctk.CTkFrame(ai_card, fg_color="transparent")
        prov_frame.pack(fill="x", padx=18, pady=5)
        ctk.CTkLabel(prov_frame, text="AI Backend", font=ctk.CTkFont(size=12), text_color=C["muted"]).pack(side="left")
        
        backend_var = ctk.StringVar(value=ai_cfg.get("backend", "auto"))
        def _on_backend(choice):
            ai_cfg["backend"] = choice
            import config as cfg
            cfg.save(self._config)
        ctk.CTkOptionMenu(prov_frame, variable=backend_var, values=["auto", "ollama", "gemini"], command=_on_backend, fg_color=C["card"]).pack(side="right")
        
        # 3. Gemini API Key
        key_frame = ctk.CTkFrame(ai_card, fg_color="transparent")
        key_frame.pack(fill="x", padx=18, pady=5)
        ctk.CTkLabel(key_frame, text="Gemini API Key (Cloud)", font=ctk.CTkFont(size=12), text_color=C["muted"]).pack(side="left")
        
        key_entry = ctk.CTkEntry(key_frame, width=200, show="*")
        key_entry.pack(side="right")
        key_entry.insert(0, ai_cfg.get("gemini_api_key", ""))
        
        def _save_key(*args):
            ai_cfg["gemini_api_key"] = key_entry.get()
            import config as cfg
            cfg.save(self._config)
        key_entry.bind("<FocusOut>", _save_key)
        
        # 4. Test & Status
        test_frame = ctk.CTkFrame(ai_card, fg_color="transparent")
        test_frame.pack(fill="x", padx=18, pady=10)
        
        status_lbl = ctk.CTkLabel(test_frame, text="Status: UNKNOWN", font=ctk.CTkFont(size=12, weight="bold"))
        status_lbl.pack(side="left")
        
        def _test_ai():
            _save_key()
            status_lbl.configure(text="Status: TESTING...", text_color=C["orange"])
            self.update_idletasks()
            
            import threading
            def _run():
                if hasattr(self._main_window, 'ai_copilot'):
                    self._main_window.ai_copilot.config = ai_cfg
                    self._main_window.ai_copilot.initialize()
                    status = self._main_window.ai_copilot.status
                    color = C["green"] if status == "READY" else C["red"]
                    self.after(0, lambda: status_lbl.configure(text=f"Status: {status}", text_color=color))
            threading.Thread(target=_run, daemon=True).start()
            
        ctk.CTkButton(test_frame, text="TEST AI", width=100, command=_test_ai, fg_color=C["card"], hover_color=C["hover"]).pack(side="right")
        
"""
    content = content[:start_idx] + new_ai_section + content[end_idx:]
    with open('gui/pages/settings.py', 'w', encoding='utf-8') as f:
        f.write(content)
    print("Updated settings.py AI section")
