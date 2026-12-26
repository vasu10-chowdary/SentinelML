with open("gui/pages/dashboard.py", "r", encoding="utf-8") as f:
    c = f.read()

new_imports = """
import customtkinter as ctk
import tkinter as tk
import time
import math
import datetime
import logging
from utils.colors import C
from gui.dashboard_3d import Dashboard3DCore
log = logging.getLogger(__name__)

class GlassPanel(ctk.CTkFrame):
    def __init__(self, master, title, **kwargs):
        super().__init__(master, fg_color="#0a0f18", border_width=1, border_color="#1a2b4c", corner_radius=6, **kwargs)
        self.title_lbl = ctk.CTkLabel(self, text=title, font=ctk.CTkFont(family="Consolas", size=11, weight="bold"), text_color="#00a8cc")
        self.title_lbl.pack(anchor="w", padx=10, pady=(5, 0))
        self.content = ctk.CTkFrame(self, fg_color="transparent")
        self.content.pack(fill="both", expand=True, padx=10, pady=5)
"""

new_build = """
    def _build(self) -> None:
        self.configure(fg_color="#050810")
        
        self.grid_columnconfigure(0, weight=1)
        self.grid_columnconfigure(1, weight=2)
        self.grid_columnconfigure(2, weight=1)
        self.grid_rowconfigure(0, weight=3)
        self.grid_rowconfigure(1, weight=1)
        
        left_frame = ctk.CTkFrame(self, fg_color="transparent")
        left_frame.grid(row=0, column=0, sticky="nsew", padx=10, pady=10)
        
        self.activity_panel = GlassPanel(left_frame, "THREAT ACTIVITY")
        self.activity_panel.pack(fill="both", expand=True, pady=(0, 10))
        
        self._lbl_files = ctk.CTkLabel(self.activity_panel.content, text="Files Inspected: 0", font=("Consolas", 12), text_color=C["white"], anchor="w")
        self._lbl_files.pack(fill="x", pady=2)
        self._lbl_dirs = ctk.CTkLabel(self.activity_panel.content, text="Dirs Inspected: 0", font=("Consolas", 12), text_color=C["white"], anchor="w")
        self._lbl_dirs.pack(fill="x", pady=2)
        self._lbl_procs = ctk.CTkLabel(self.activity_panel.content, text="Processes: 0", font=("Consolas", 12), text_color=C["white"], anchor="w")
        self._lbl_procs.pack(fill="x", pady=2)
        
        ctk.CTkFrame(self.activity_panel.content, height=1, fg_color="#1a2b4c").pack(fill="x", pady=10)
        
        self._lbl_susp_procs = ctk.CTkLabel(self.activity_panel.content, text="Suspicious Procs: 0", font=("Consolas", 12), text_color=C["yellow"], anchor="w")
        self._lbl_susp_procs.pack(fill="x", pady=2)
        self._lbl_susp_files = ctk.CTkLabel(self.activity_panel.content, text="Suspicious Files: 0", font=("Consolas", 12), text_color=C["yellow"], anchor="w")
        self._lbl_susp_files.pack(fill="x", pady=2)
        self._lbl_entropy = ctk.CTkLabel(self.activity_panel.content, text="Max Entropy: 0.00", font=("Consolas", 12), text_color=C["muted"], anchor="w")
        self._lbl_entropy.pack(fill="x", pady=2)

        self.stats_panel = GlassPanel(left_frame, "SYSTEM LIFETIME")
        self.stats_panel.pack(fill="both", expand=False)
        self._tile_scans = ctk.CTkLabel(self.stats_panel.content, text="0 Scans", font=("Consolas", 12), text_color=C["white"], anchor="w")
        self._tile_scans.pack(fill="x")
        self._tile_threats = ctk.CTkLabel(self.stats_panel.content, text="0 Threats", font=("Consolas", 12), text_color=C["white"], anchor="w")
        self._tile_threats.pack(fill="x")
        self._tile_uptime = ctk.CTkLabel(self.stats_panel.content, text="0m Uptime", font=("Consolas", 12), text_color=C["white"], anchor="w")
        self._tile_uptime.pack(fill="x")

        center_frame = ctk.CTkFrame(self, fg_color="transparent")
        center_frame.grid(row=0, column=1, sticky="nsew", padx=10, pady=10)
        
        self.core = Dashboard3DCore(center_frame, width=450, height=350)
        self.core.pack(expand=True, fill="both")
        
        self._status_desc = ctk.CTkLabel(center_frame, text="Awaiting system scan initialization...", text_color=C["muted"], font=("Consolas", 12))
        self._status_desc.pack(pady=5)
        
        self._scan_btn = ctk.CTkButton(center_frame, text="INITIATE SCAN", font=ctk.CTkFont(family="Consolas", weight="bold"), 
                                       fg_color="#006488", hover_color="#0088aa", command=self._on_scan)
        self._scan_btn.pack(pady=10)
        
        right_frame = ctk.CTkFrame(self, fg_color="transparent")
        right_frame.grid(row=0, column=2, sticky="nsew", padx=10, pady=10)
        
        self.ml_panel = GlassPanel(right_frame, "ML PIPELINE")
        self.ml_panel.pack(fill="both", expand=True, pady=(0, 10))
        
        # Safe string formatting for powershell wrapper
        flow_lines = [
            "[ RAW TELEMETRY ]",
            "       |",
            "       v",
            "[ FEATURE EXTRACT (19) ]",
            "       |",
            "       v",
            "[ STANDARD SCALER ]",
            "       |",
            "       v",
            "[ RANDOM FOREST ]"
        ]
        
        ctk.CTkLabel(self.ml_panel.content, text="\\n".join(flow_lines), font=("Consolas", 10), text_color="#00d4ff", justify="center").pack(pady=5)
        
        self._lbl_ml_prob = ctk.CTkLabel(self.ml_panel.content, text="Probability: N/A", font=("Consolas", 14, "bold"), text_color=C["white"])
        self._lbl_ml_prob.pack(pady=5)
        self._lbl_ml_class = ctk.CTkLabel(self.ml_panel.content, text="Class: N/A", font=("Consolas", 14, "bold"), text_color=C["white"])
        self._lbl_ml_class.pack(pady=5)
        
        self.action_panel = GlassPanel(right_frame, "ACTIONS")
        self.action_panel.pack(fill="both", expand=False)
        ctk.CTkButton(self.action_panel.content, text="Generate Report", fg_color="#1a2b4c", command=self._generate_incident_report).pack(fill="x", pady=5)
        self._ai_desc = ctk.CTkLabel(self.action_panel.content, text="", font=("Consolas", 10), text_color=C["muted"])
        self._ai_desc.pack()
        
        bottom_frame = ctk.CTkFrame(self, fg_color="transparent")
        bottom_frame.grid(row=1, column=0, columnspan=3, sticky="nsew", padx=10, pady=(0, 10))
        
        self.guard_panel = GlassPanel(bottom_frame, "SYSTEM GUARD")
        self.guard_panel.pack(side="left", fill="both", expand=True, padx=(0, 5))
        self._guard_status_label = ctk.CTkLabel(self.guard_panel.content, text="Guard: Standby", font=("Consolas", 12), text_color=C["muted"], anchor="w")
        self._guard_status_label.pack(side="left", padx=10)
        
        self._progress_bar = ctk.CTkProgressBar(self.guard_panel.content, progress_color="#00d4ff")
        self._progress_bar.pack(side="left", fill="x", expand=True, padx=20)
        self._progress_bar.set(0)
"""

import re

# 1. Insert imports safely
idx = c.find("class DashboardPage")
c = c[:idx] + new_imports.replace("import customtkinter as ctk\nimport tkinter as tk\nimport time\nimport math\nimport datetime\nimport logging\nfrom utils.colors import C\nfrom gui.dashboard_3d import Dashboard3DCore\nlog = logging.getLogger(__name__)", "") + "\n\n" + c[idx:]

# 2. Replace _build
c = re.sub(r"    def _build\(self\) -> None:.*?(?=    def _build_risk_meter)", new_build.strip("\n") + "\n\n", c, flags=re.DOTALL)

# 3. Patch _on_scan_complete
scan_complete_injection = """
        if scan_result and hasattr(self, '_lbl_files'):
            self._lbl_files.configure(text=f"Files Inspected: {scan_result.files_inspected}")
            self._lbl_dirs.configure(text=f"Dirs Inspected: {scan_result.directories_inspected}")
            self._lbl_procs.configure(text=f"Processes: {scan_result.processes_analyzed}")
            self._lbl_susp_procs.configure(text=f"Suspicious Procs: {scan_result.suspicious_processes}")
            self._lbl_susp_files.configure(text=f"Suspicious Files: {len(getattr(scan_result, 'suspicious_files', []))}")
            
            f = getattr(scan_result, '_features', None)
            if f is not None and f.shape == (1, 19):
                self._lbl_entropy.configure(text=f"Avg Entropy: {f[0][2]:.2f}")
            
            if getattr(scan_result, 'ml_executed', False):
                self._lbl_ml_prob.configure(text=f"Probability: {scan_result.ml_probability*100:.1f}%")
                self._lbl_ml_class.configure(text=f"Class: {threat_level}")
"""
c = c.replace("self.update_threat_status(threat_level, probability)", "self.update_threat_status(threat_level, probability)\n" + scan_complete_injection)

# 4. Patch update_stats
stats_injection = """
        if hasattr(self, '_tile_scans'):
            self._tile_scans.configure(text=f"{scans} Scans")
            self._tile_threats.configure(text=f"{threats} Threats")
            self._tile_uptime.configure(text=f"{minutes}m Uptime")
"""
c = c.replace("self._tile_scans.configure(text=str(scans))", stats_injection + "        #")

# 5. Patch update_threat_status
threat_injection = """
        if hasattr(self, 'core'):
            self.core.set_state(level, risk_score=probability)
        if hasattr(self, '_status_desc'):
            self._status_desc.configure(text=desc_map.get(level, "Unknown status"))
"""
c = c.replace("self._status_desc.configure(text=desc_map.get(level, \"Unknown status\"))", threat_injection)

# 6. Patch _update_scan_progress
prog_injection = """
        if hasattr(self, '_progress_bar'):
            self._progress_bar.set(current / max(1, total))
            if hasattr(self, 'core') and self.core.state != "SCANNING":
                self.core.set_state("SCANNING")
"""
c = c.replace("self._progress_bar.set(current / total)", prog_injection)

# 7. Strip old UI widget calls cleanly
c = re.sub(r"[ \t]+self\._status_dot\.configure\(.*?\n", "", c)
c = re.sub(r"[ \t]+self\._status_title\.configure\(.*?\n", "", c)
c = re.sub(r"[ \t]+self\._risk_score_label\.configure\(.*?\n", "", c)
c = re.sub(r"[ \t]+self\._risk_progress\.configure\(.*?\n", "", c)
c = re.sub(r"[ \t]+self\._risk_progress\.set\(.*?\n", "", c)
c = re.sub(r"[ \t]+self\._risk_level_label\.configure\(.*?\n", "", c)

with open("gui/pages/dashboard.py", "w", encoding="utf-8") as f:
    f.write(c)

print("Safely patched Dashboard")
