with open("gui/pages/dashboard.py", "r", encoding="utf-8") as f:
    content = f.read()

import_code = "from utils.paths import get_reports_dir\nfrom gui.dashboard_3d import Dashboard3DCore\n"
content = content.replace("from utils.paths import get_reports_dir\n", import_code)

old_status = """        # Status card
        status_card = ctk.CTkFrame(self, fg_color=C["panel"], corner_radius=14, border_width=1, border_color=C["border"])
        status_card.grid(row=1, column=0, sticky="ew", padx=32, pady=(22, 0))
        status_card.grid_columnconfigure(1, weight=1)

        self._status_dot = ctk.CTkLabel(status_card, text="*", font=ctk.CTkFont(size=28), text_color=C["muted"])
        self._status_dot.grid(row=0, column=0, padx=(24, 12), pady=22, rowspan=2)

        self._status_title = ctk.CTkLabel(status_card, text="READY TO SCAN", font=ctk.CTkFont(size=18, weight="bold"), text_color=C["muted"], anchor="w")
        self._status_title.grid(row=0, column=1, sticky="w", pady=(22, 2))

        self._status_desc = ctk.CTkLabel(status_card, text="Click 'Fast Live Scan' to begin analyzing your system.", font=ctk.CTkFont(size=13), text_color=C["muted"], anchor="w")
        self._status_desc.grid(row=1, column=1, sticky="w", pady=(0, 22))"""

new_status = """        # Premium 3D Shield Core
        self._shield_core = Dashboard3DCore(self, height=260)
        self._shield_core.grid(row=1, column=0, sticky="ew", padx=32, pady=(22, 0))"""

content = content.replace(old_status, new_status)

old_update = """    def _update_status_ui(self) -> None:
        if self._threat_level == "IDLE":
            self._status_dot.configure(text="", text_color=C["muted"])
            self._status_title.configure(text="READY TO SCAN", text_color=C["white"])
            self._status_desc.configure(text="Click 'Fast Live Scan' to begin analyzing your system.")
        elif self._threat_level == "SCANNING":
            self._status_dot.configure(text="", text_color=C["accent"])
            self._status_title.configure(text="SCAN IN PROGRESS", text_color=C["accent"])
            self._status_desc.configure(text="Analyzing running processes and filesystem features...")
        elif self._threat_level == "SAFE":
            self._status_dot.configure(text="", text_color=C["safe"])
            self._status_title.configure(text="SYSTEM SECURE", text_color=C["safe"])
            self._status_desc.configure(text="No suspicious ransomware behavior detected.")
        elif self._threat_level == "WARNING":
            self._status_dot.configure(text="!", text_color=C["warning"])
            self._status_title.configure(text="WARNING", text_color=C["warning"])
            self._status_desc.configure(text="Anomalous behavior detected. AI analysis recommended.")
        elif self._threat_level == "THREAT DETECTED":
            self._status_dot.configure(text="X", text_color=C["danger"])
            self._status_title.configure(text="THREAT DETECTED", text_color=C["danger"])
            self._status_desc.configure(text="High-risk ransomware behavior identified. Immediate action required.")
        elif self._threat_level == "ANALYSIS ERROR":
            self._status_dot.configure(text="?", text_color=C["warning"])
            self._status_title.configure(text="ANALYSIS ERROR", text_color=C["warning"])
            self._status_desc.configure(text="Failed to complete ML prediction.")"""

new_update = """    def _update_status_ui(self) -> None:
        self._shield_core.set_state(self._threat_level, self._risk_score)"""

content = content.replace(old_update, new_update)

with open("gui/pages/dashboard.py", "w", encoding="utf-8") as f:
    f.write(content)
print("Dashboard 3D Core integrated")
