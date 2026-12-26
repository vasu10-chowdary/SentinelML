import os

code = """
import threading
import time
import datetime
import webbrowser
import customtkinter as ctk
from constants import COLOURS as C
from utils.logging_config import get_gui_logger
from utils.paths import get_reports_dir

log = get_gui_logger()

class DashboardPage(ctk.CTkFrame):
    def __init__(self, master, config: dict, **kwargs):
        super().__init__(master, fg_color=C["bg"], **kwargs)
        self._config = config
        self._threat_level = "IDLE"
        self._guard_active = False
        self._risk_score = 0.0
        self._scanning = False
        self._scans_completed = 0
        self._main_window = master
        self._last_scan_result = None
        
        self._build()

    def _build(self) -> None:
        self.grid_columnconfigure(0, weight=1)
        self.grid_columnconfigure(1, weight=0)
        self.grid_rowconfigure(3, weight=0)
        self.grid_rowconfigure(4, weight=1) # The feed or response area gets the weight

        # Demo Banner
        import demo_data
        if demo_data.is_demo_mode():
            demo_banner = ctk.CTkFrame(self, fg_color="#ff6b00", corner_radius=0, height=40)
            demo_banner.grid(row=0, column=0, columnspan=2, sticky="ew", padx=0, pady=0)
            ctk.CTkLabel(
                demo_banner,
                text="[ DEMO MODE - SIMULATED DATA FOR DEMONSTRATION PURPOSES ]",
                font=ctk.CTkFont(size=14, weight="bold"),
                text_color="#000000",
            ).pack(pady=10)
            header_row = 1
        else:
            header_row = 0

        # Header
        header = ctk.CTkFrame(self, fg_color="transparent")
        header.grid(row=header_row, column=0, columnspan=2, sticky="ew", padx=32, pady=(28, 0))

        ctk.CTkLabel(
            header,
            text="Dashboard",
            font=ctk.CTkFont(size=26, weight="bold"),
            text_color=C["white"],
        ).pack(side="left")

        ctk.CTkLabel(
            header,
            text="Real-time threat detection and system monitoring",
            font=ctk.CTkFont(size=13),
            text_color=C["muted"],
        ).pack(side="left", padx=(14, 0), pady=(6, 0))
        
        self._guard_status_label = ctk.CTkLabel(
            header,
            text="\\u26a0 Guard: Inactive",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color=C["muted"],
        )
        self._guard_status_label.pack(side="right")

        # Status card
        status_card = ctk.CTkFrame(self, fg_color=C["panel"], corner_radius=14, border_width=1, border_color=C["border"])
        status_card.grid(row=1, column=0, sticky="ew", padx=32, pady=(22, 0))
        status_card.grid_columnconfigure(1, weight=1)

        self._status_dot = ctk.CTkLabel(status_card, text="*", font=ctk.CTkFont(size=28), text_color=C["muted"])
        self._status_dot.grid(row=0, column=0, padx=(24, 12), pady=22, rowspan=2)

        self._status_title = ctk.CTkLabel(status_card, text="READY TO SCAN", font=ctk.CTkFont(size=18, weight="bold"), text_color=C["muted"], anchor="w")
        self._status_title.grid(row=0, column=1, sticky="w", pady=(22, 2))

        self._status_desc = ctk.CTkLabel(status_card, text="Click 'Fast Live Scan' to analyze your system for threats.", font=ctk.CTkFont(size=12), text_color=C["muted"], anchor="w")
        self._status_desc.grid(row=1, column=1, sticky="w", pady=(0, 22))

        self._scan_btn = ctk.CTkButton(
            status_card, text="\\u25b6 Fast Live Scan", font=ctk.CTkFont(size=13, weight="bold"),
            fg_color=C["accent"], hover_color="#00b896", text_color="#0d1117",
            corner_radius=8, width=160, height=38, command=self._on_scan,
        )
        self._scan_btn.grid(row=0, column=2, rowspan=2, padx=(0, 24))

        # Risk Meter
        self._build_risk_meter()

        # Stat tiles
        tiles_row = ctk.CTkFrame(self, fg_color="transparent")
        tiles_row.grid(row=2, column=0, columnspan=2, sticky="new", padx=32, pady=22)
        tiles_row.grid_columnconfigure((0, 1, 2, 3), weight=1, uniform="tile")

        self._tile_scans   = self._make_tile(tiles_row, "Scans Today",   "0",  C["accent2"],  0)
        self._tile_threats = self._make_tile(tiles_row, "Threats Found", "0",  C["red"],      1)
        self._tile_blocked = self._make_tile(tiles_row, "Blocked",       "0",  C["green"],    2)
        self._tile_uptime  = self._make_tile(tiles_row, "Guard Uptime",  "0m", C["yellow"],   3)

        # Dynamic Content Area (Feed or Response Panel)
        self._dynamic_area = ctk.CTkFrame(self, fg_color="transparent")
        self._dynamic_area.grid(row=3, column=0, columnspan=2, sticky="nsew", padx=32, pady=(0, 24), rowspan=2)
        self._dynamic_area.grid_rowconfigure(0, weight=1)
        self._dynamic_area.grid_columnconfigure(0, weight=1)
        
        # Build Feed (Normal mode)
        self._feed_frame = ctk.CTkFrame(self._dynamic_area, fg_color=C["panel"], corner_radius=12, border_width=1, border_color=C["border"])
        self._feed_frame.grid(row=0, column=0, sticky="nsew")
        
        ctk.CTkLabel(
            self._feed_frame,
            text="No recent activity.\\nRun a scan or wait for the background guard to report.",
            font=ctk.CTkFont(size=13), text_color=C["muted"], justify="center",
        ).place(relx=0.5, rely=0.5, anchor="center")
        
        # Build Response Panel (Hidden initially)
        self._response_frame = ctk.CTkFrame(self._dynamic_area, fg_color=C["panel"], corner_radius=12, border_width=1, border_color=C["red"])
        
        self._response_title = ctk.CTkLabel(self._response_frame, text="", font=ctk.CTkFont(size=18, weight="bold"), text_color=C["red"], anchor="w")
        self._response_title.grid(row=0, column=0, sticky="w", padx=24, pady=(24, 8))
        
        self._response_desc = ctk.CTkLabel(self._response_frame, text="", font=ctk.CTkFont(size=13), text_color=C["white"], justify="left", anchor="w")
        self._response_desc.grid(row=1, column=0, sticky="w", padx=24, pady=(0, 24))
        
        button_frame = ctk.CTkFrame(self._response_frame, fg_color="transparent")
        button_frame.grid(row=2, column=0, sticky="w", padx=24, pady=(0, 24))
        
        self._btn_report = ctk.CTkButton(button_frame, text="GENERATE REPORT", font=ctk.CTkFont(weight="bold"), fg_color=C["bg"], border_width=1, border_color=C["border"], hover_color=C["panel"], command=self._generate_incident_report)
        self._btn_report.pack(side="left", padx=(0, 10))
        
        self._btn_cybercrime = ctk.CTkButton(button_frame, text="REPORT CYBERCRIME", font=ctk.CTkFont(weight="bold"), fg_color=C["bg"], border_width=1, border_color=C["red"], text_color=C["red"], hover_color=C["panel"], command=self._report_cybercrime)
        self._btn_cybercrime.pack(side="left", padx=(0, 10))

    def _build_risk_meter(self) -> None:
        risk_frame = ctk.CTkFrame(self, fg_color=C["panel"], corner_radius=14, border_width=1, border_color=C["border"], width=200)
        risk_frame.grid(row=1, column=1, sticky="ns", padx=(0, 32), pady=(22, 0))
        risk_frame.grid_propagate(False)

        ctk.CTkLabel(risk_frame, text="RISK METER", font=ctk.CTkFont(size=10, weight="bold"), text_color=C["muted"]).pack(pady=(16, 8))
        self._risk_score_label = ctk.CTkLabel(risk_frame, text="---", font=ctk.CTkFont(size=32, weight="bold"), text_color=C["muted"])
        self._risk_score_label.pack(pady=(4, 8))
        
        self._risk_progress = ctk.CTkProgressBar(risk_frame, width=160, height=12, corner_radius=6, progress_color=C["muted"])
        self._risk_progress.pack(pady=(0, 12))
        self._risk_progress.set(0.0)
        
        self._risk_level_label = ctk.CTkLabel(risk_frame, text="IDLE", font=ctk.CTkFont(size=13, weight="bold"), text_color=C["muted"])
        self._risk_level_label.pack(pady=(4, 16))

    @staticmethod
    def _make_tile(parent, label, value, accent, col):
        card = ctk.CTkFrame(parent, fg_color=C["panel"], corner_radius=12, border_width=1, border_color=C["border"])
        card.grid(row=0, column=col, padx=(0, 14) if col < 3 else 0, sticky="ew")
        ctk.CTkLabel(card, text=label, font=ctk.CTkFont(size=11), text_color=C["muted"]).pack(anchor="w", padx=18, pady=(16, 2))
        val_lbl = ctk.CTkLabel(card, text=value, font=ctk.CTkFont(size=28, weight="bold"), text_color=accent)
        val_lbl.pack(anchor="w", padx=18, pady=(0, 16))
        return val_lbl

    def _on_scan(self) -> None:
        if self._scanning: return
        log.info("User initiated scan")
        self._scanning = True
        self._scan_btn.configure(text="\\u25b6 Scanning...", state="disabled")
        
        # Hide response panel, show feed
        self._response_frame.grid_forget()
        self._feed_frame.grid(row=0, column=0, sticky="nsew")

        self._status_dot.configure(text_color=C["accent"])
        self._status_title.configure(text="SCANNING", text_color=C["accent"])
        self._status_desc.configure(text="Scanning filesystem and processes...", text_color=C["muted"])
        self._risk_score_label.configure(text="...", text_color=C["accent"])
        self._risk_level_label.configure(text="SCANNING", text_color=C["accent"])

        try:
            if hasattr(self._main_window, 'update_sidebar_status'):
                self._main_window.update_sidebar_status("SCANNING", C["accent"])
        except Exception: pass

        threading.Thread(target=self._run_scan_thread, daemon=True, name="ScanThread").start()

    def _run_scan_thread(self) -> None:
        try:
            import demo_data
            if demo_data.is_demo_mode():
                time.sleep(2)
                demo_result = demo_data.generate_random_demo_scan()
                threat_level = demo_result["threat_level"]
                probability = demo_result["probability"]
                self._last_scan_result = demo_result
                self.after(0, self._on_scan_complete, threat_level, probability)
                return

            from scanner.scan_engine import ScanEngine, ScanType
            engine = ScanEngine()
            
            def progress_update(scan_result):
                self.after(0, self._update_scan_progress, scan_result)
            
            result = engine.scan(ScanType.QUICK, progress_callback=progress_update)
            self._last_scan_result = result
            
            if not result.was_successful():
                self.after(0, self._on_scan_error, result.error_message or "Scan incomplete")
                return

            self.after(0, self._on_scan_complete, result.threat_level, result.ml_probability)
        except Exception as e:
            log.error("Scan thread failed: %s", e, exc_info=True)
            self.after(0, self._on_scan_error, str(e))

    def _update_scan_progress(self, scan_result) -> None:
        try:
            state_name = scan_result.state.value.upper().replace("_", " ")
            progress_text = f"{state_name}: "
            if scan_result.files_inspected > 0: progress_text += f"{scan_result.files_inspected} files, "
            if scan_result.directories_inspected > 0: progress_text += f"{scan_result.directories_inspected} dirs, "
            if scan_result.processes_analyzed > 0: progress_text += f"{scan_result.processes_analyzed} processes"
            self._status_desc.configure(text=progress_text, text_color=C["muted"])
        except Exception: pass

    def _on_scan_complete(self, threat_level: str, probability: float) -> None:
        self._scanning = False
        self._scans_completed += 1
        
        if threat_level != "SAFE":
            self.update_stats(scans=self._scans_completed, threats=int(self._tile_threats.cget("text")) + 1)
        else:
            self.update_stats(scans=self._scans_completed)

        self.update_threat_status(threat_level, probability)
        
        # Show response panel if WARNING or CRITICAL
        if threat_level in ["WARNING", "CRITICAL", "THREAT_DETECTED"]:
            self._show_response_panel(threat_level)
            
        self._scan_btn.configure(text="\\u25b6 Fast Live Scan", state="normal")

    def _show_response_panel(self, level: str) -> None:
        self._feed_frame.grid_forget()
        self._response_frame.grid(row=0, column=0, sticky="nsew")
        
        if level == "WARNING":
            self._response_frame.configure(border_color=C["yellow"])
            self._response_title.configure(text="\\u26a0 SECURITY WARNING", text_color=C["yellow"])
            text = (
                "Suspicious activity was detected.\\n\\n"
                "Recommended actions:\\n"
                "1. Review the scan details.\\n"
                "2. Do not open suspicious files.\\n"
                "3. Disconnect the affected device from the network if you suspect active compromise.\\n"
                "4. Run a deeper scan.\\n"
                "5. Generate an incident report.\\n"
                "6. If you believe you are a victim of cybercrime, report the incident to the appropriate authorities."
            )
            self._response_desc.configure(text=text)
        else:
            self._response_frame.configure(border_color=C["red"])
            self._response_title.configure(text="\\U0001f6a8 THREAT DETECTED", text_color=C["red"])
            text = (
                "Malicious or suspicious activity detected.\\n\\n"
                "Recommended immediate actions:\\n"
                "1. Stop interacting with suspicious files.\\n"
                "2. Disconnect the affected system from the network if active compromise is suspected.\\n"
                "3. Preserve evidence.\\n"
                "4. Generate an incident report.\\n"
                "5. Contact your organization's IT/security team.\\n"
                "6. Report cybercrime when appropriate."
            )
            self._response_desc.configure(text=text)

    def _generate_incident_report(self) -> None:
        try:
            reports_dir = get_reports_dir()
            ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            report_path = reports_dir / f"Incident_Report_{ts}.txt"
            
            import socket, platform
            hostname = socket.gethostname()
            os_info = platform.system() + " " + platform.release()
            
            report = f"SENTINELML V2 INCIDENT REPORT\\n"
            report += f"===============================\\n"
            report += f"Timestamp: {datetime.datetime.now().isoformat()}\\n"
            report += f"Hostname: {hostname}\\n"
            report += f"Platform: {os_info}\\n\\n"
            
            if hasattr(self._last_scan_result, 'files_inspected'):
                sr = self._last_scan_result
                report += f"SCAN STATISTICS\\n"
                report += f"---------------\\n"
                report += f"Files Inspected: {sr.files_inspected}\\n"
                report += f"Dirs Inspected: {sr.directories_inspected}\\n"
                report += f"Processes Analyzed: {sr.processes_analyzed}\\n"
                report += f"Duration: {sr.elapsed_seconds:.2f} seconds\\n\\n"
                
                report += f"ANALYSIS RESULTS\\n"
                report += f"----------------\\n"
                report += f"Threat Level: {sr.threat_level}\\n"
                report += f"ML Probability: {sr.ml_probability:.4f}\\n"
                if sr.suspicious_files:
                    report += f"Suspicious Files Found: {len(sr.suspicious_files)}\\n"
            else:
                report += f"[DEMO/SIMULATED DATA ONLY]\\n"
                
            with open(report_path, "w", encoding="utf-8") as f:
                f.write(report)
                
            import tkinter.messagebox
            tkinter.messagebox.showinfo(
                "Report Generated",
                f"Incident report generated successfully.\\n\\nSaved to:\\n{report_path}"
            )
        except Exception as e:
            log.error("Failed to generate report: %s", e)

    def _report_cybercrime(self) -> None:
        try:
            import tkinter.messagebox
            tkinter.messagebox.showinfo(
                "Cybercrime Reporting",
                "For cybercrime reporting in India, use the official National Cyber Crime Reporting Portal or call 1930.\\n\\n"
                "National Cyber Crime Helpline: 1930\\n\\n"
                "Click OK to open https://cybercrime.gov.in/ in your browser."
            )
            webbrowser.open("https://cybercrime.gov.in/")
        except Exception as e:
            log.error("Failed to open browser: %s", e)

    def _on_scan_error(self, error_msg: str) -> None:
        self._scanning = False
        self._scan_btn.configure(text="\\u25b6 Fast Live Scan", state="normal")
        log.error("CRITICAL: Scan failed: %s", error_msg)
        
        self._status_dot.configure(text_color=C["orange"])
        self._status_title.configure(text="SCAN ERROR", text_color=C["orange"])
        self._status_desc.configure(text=f"\\u26a0 Analysis failed: {error_msg}. No security classification available.", text_color=C["red"])
        
        self._risk_score_label.configure(text="ERR", text_color=C["orange"])
        self._risk_progress.configure(progress_color=C["orange"])
        self._risk_progress.set(0.0)
        self._risk_level_label.configure(text="ERROR", text_color=C["orange"])
        
        try:
            if hasattr(self._main_window, 'update_sidebar_status'):
                self._main_window.update_sidebar_status("SCAN ERROR", C["orange"])
        except Exception: pass

    def update_stats(self, scans: int = 0, threats: int = 0, blocked: int = 0, uptime_s: int = 0) -> None:
        minutes = uptime_s // 60
        self._tile_scans.configure(text=str(scans))
        self._tile_threats.configure(text=str(threats))
        self._tile_blocked.configure(text=str(blocked))
        self._tile_uptime.configure(text=f"{minutes}m")

    def update_threat_status(self, level: str, probability: float = 0.0) -> None:
        self._threat_level = level
        self._risk_score = probability
        
        # Override internally to map THREAT_DETECTED to CRITICAL visually for backward compatibility,
        # but display the right text.
        color_map = {"SAFE": C["green"], "WARNING": C["yellow"], "CRITICAL": C["red"], "THREAT_DETECTED": C["red"]}
        color = color_map.get(level, C["green"])
        
        self._status_dot.configure(text_color=color)
        
        disp_level = level.replace("_", " ")
        self._status_title.configure(text=f"SYSTEM {disp_level}", text_color=color)
        
        desc_map = {
            "SAFE": "\\u2714 No threats detected. Real-time protection active.",
            "WARNING": "\\u26a0 Suspicious activity detected. Review threat log.",
            "CRITICAL": "\\u26a0 Malicious activity detected! Immediate action required.",
            "THREAT_DETECTED": "\\u26a0 Malicious activity detected! Immediate action required.",
        }
        self._status_desc.configure(text=desc_map.get(level, "Unknown status"), text_color=C["muted"])
        
        percent = int(probability * 100)
        self._risk_score_label.configure(text=f"{percent}%", text_color=color)
        self._risk_progress.configure(progress_color=color)
        self._risk_progress.set(probability)
        self._risk_level_label.configure(text=disp_level, text_color=color)
        
        try:
            if hasattr(self._main_window, 'update_sidebar_status'):
                self._main_window.update_sidebar_status(f"SYSTEM {disp_level}", color)
        except Exception: pass

    def update_guard_status(self, active: bool) -> None:
        self._guard_active = active
        if active:
            self._guard_status_label.configure(text="\\u2714 Guard: Active", text_color=C["green"])
        else:
            self._guard_status_label.configure(text="\\u26a0 Guard: Inactive", text_color=C["muted"])

"""

with open('gui/pages/dashboard.py', 'w', encoding='utf-8') as f:
    f.write(code)

import py_compile
py_compile.compile('gui/pages/dashboard.py', doraise=True)
print("dashboard.py generated and compiled.")
