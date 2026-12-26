import os
import re

filepath = 'gui/pages/dashboard.py'
with open(filepath, 'r', encoding='utf-8') as f:
    content = f.read()

# 1. Add AI Panel method
ai_panel_code = """
    def _build_ai_card(self) -> None:
        self._ai_frame = ctk.CTkFrame(self, fg_color=C["card"], corner_radius=12)
        # Put it below the dynamic area
        self._ai_frame.grid(row=5, column=0, columnspan=2, sticky="ew", padx=32, pady=(0, 24))
        self._ai_frame.grid_columnconfigure(1, weight=1)

        title = ctk.CTkLabel(
            self._ai_frame, text="SENTINELAI SECURITY COPILOT",
            font=ctk.CTkFont(size=12, weight="bold"), text_color=C["muted"]
        )
        title.grid(row=0, column=0, sticky="w", padx=24, pady=(20, 8))

        self._ai_status = ctk.CTkLabel(
            self._ai_frame, text="Status: READY",
            font=ctk.CTkFont(size=12), text_color=C["green"]
        )
        self._ai_status.grid(row=0, column=1, sticky="w", padx=24, pady=(20, 8))
        
        self._ai_desc = ctk.CTkLabel(
            self._ai_frame, text="SentinelAI is ready to analyze scan results.",
            font=ctk.CTkFont(size=13), text_color=C["text"], justify="left"
        )
        self._ai_desc.grid(row=1, column=0, columnspan=2, sticky="w", padx=24, pady=(0, 20))
        
        btn_frame = ctk.CTkFrame(self._ai_frame, fg_color="transparent")
        btn_frame.grid(row=2, column=0, columnspan=2, sticky="w", padx=24, pady=(0, 20))
        
        self._ai_analyze_btn = ctk.CTkButton(
            btn_frame, text="AI ANALYSIS", width=120, height=32,
            fg_color=C["blue"], hover_color=C["hover"],
            command=self._run_ai_analysis
        )
        self._ai_analyze_btn.pack(side="left", padx=(0, 12))
        
        if hasattr(self._main_window, 'ai_copilot'):
            ai_status = self._main_window.ai_copilot.status
            if ai_status != "READY":
                self._ai_status.configure(text=f"Status: {ai_status}", text_color=C["muted"])
                self._ai_desc.configure(text="SentinelAI is currently unavailable or not configured.", text_color=C["muted"])
                self._ai_analyze_btn.configure(state="disabled")
        else:
            self._ai_status.configure(text="Status: UNAVAILABLE", text_color=C["muted"])
            self._ai_analyze_btn.configure(state="disabled")

    def _run_ai_analysis(self) -> None:
        if not self._last_scan_result:
            self._ai_desc.configure(text="No recent scan available for analysis.")
            return
            
        self._ai_desc.configure(text="Analyzing scan with SentinelAI...", text_color=C["blue"])
        self._ai_analyze_btn.configure(state="disabled")
        self.update_idletasks()
        
        import threading
        def _analyze():
            try:
                response = self._main_window.ai_copilot.explain_scan(self._last_scan_result)
                self.after(0, lambda: self._show_ai_result(response))
            except Exception as e:
                self.after(0, lambda: self._show_ai_result(f"Error: {e}"))
                
        threading.Thread(target=_analyze, daemon=True).start()
        
    def _show_ai_result(self, response: str) -> None:
        self._ai_analyze_btn.configure(state="normal")
        # Format response to fit nicely (or open a popup)
        # Let's open a Toplevel for full detail
        top = ctk.CTkToplevel(self)
        top.title("SentinelAI Analysis")
        top.geometry("600x450")
        top.attributes("-topmost", True)
        
        text_box = ctk.CTkTextbox(top, wrap="word", font=ctk.CTkFont(size=13))
        text_box.pack(fill="both", expand=True, padx=20, pady=20)
        text_box.insert("0.0", response)
        text_box.configure(state="disabled")
        
        self._ai_desc.configure(text="Analysis complete. See detailed view.", text_color=C["text"])
"""

if "_build_ai_card" not in content:
    content = content.replace("def _on_scan_complete", ai_panel_code + "\n    def _on_scan_complete")
    
    # inject into _build()
    build_injection = """        self._build_stats_row(tiles_row)
        
        self._build_ai_card()"""
    content = content.replace("self._build_stats_row(tiles_row)", build_injection)

with open('gui/pages/dashboard.py', 'w', encoding='utf-8') as f:
    f.write(content)
