with open("gui/pages/dashboard.py", "r", encoding="utf-8") as f:
    c = f.read()

report_methods = """
    def _generate_incident_report(self) -> None:
        import tkinter.messagebox
        include_ai = False
        if getattr(self._main_window, "ai_copilot", None):
            include_ai = tkinter.messagebox.askyesno("SentinelAI", "Include an AI-generated summary in this report? (This may take a few seconds)")

        if include_ai:
            if hasattr(self, "_ai_desc"):
                self._ai_desc.configure(text="Generating AI report summary...", text_color="#00d4ff")
            self.update_idletasks()
            import threading
            def _async_report():
                try:
                    ai_summary = self._main_window.ai_copilot.explain_scan(self._last_scan_result)
                    self.after(0, lambda: self._do_generate_report(ai_summary))
                except Exception as e:
                    self.after(0, lambda: self._do_generate_report(f"AI failed: {e}"))
            threading.Thread(target=_async_report, daemon=True).start()
        else:
            self._do_generate_report(None)

    def _do_generate_report(self, ai_summary: str = None) -> None:
        try:
            if ai_summary is not None and hasattr(self, "_ai_desc"):
                self._ai_desc.configure(text="AI summary complete.", text_color="#ffffff")
            import datetime
            ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            default_name = f"SentinelML_Incident_Report_{ts}.txt"
            
            import tkinter.filedialog
            import os
            
            report_path = tkinter.filedialog.asksaveasfilename(
                title="Save SentinelML Incident Report",
                initialfile=default_name,
                defaultextension=".txt",
                filetypes=[("Text files", "*.txt"), ("All files", "*.*")]
            )
            
            if not report_path:
                return
                
            import socket, platform
            hostname = socket.gethostname()
            os_info = platform.system() + " " + platform.release()
            
            report = f"SENTINELML V2 INCIDENT REPORT\\n===============================\\n"
            report += f"Timestamp: {datetime.datetime.now().isoformat()}\\n"
            report += f"Hostname: {hostname}\\nPlatform: {os_info}\\n\\n"
            
            if hasattr(self, "_last_scan_result") and hasattr(self._last_scan_result, 'files_inspected'):
                sr = self._last_scan_result
                report += f"SCAN STATISTICS\\n---------------\\n"
                report += f"Files Inspected: {sr.files_inspected}\\n"
                report += f"Dirs Inspected: {sr.directories_inspected}\\n"
                report += f"Processes Analyzed: {sr.processes_analyzed}\\n"
                report += f"Duration: {sr.elapsed_seconds:.2f} seconds\\n\\n"
                report += f"ANALYSIS RESULTS\\n----------------\\n"
                report += f"Threat Level: {sr.threat_level}\\n"
                report += f"ML Probability: {sr.ml_probability:.4f}\\n"
                if getattr(sr, 'suspicious_files', None):
                    report += f"Suspicious Files Found: {len(sr.suspicious_files)}\\n"
            
            if ai_summary:
                report += f"\\nSENTINELAI ANALYSIS\\n-------------------\\n{ai_summary}\\n"
                
            with open(report_path, "w", encoding="utf-8") as f:
                f.write(report)
                
            import tkinter.messagebox
            if tkinter.messagebox.askyesno("Report Saved", f"Report saved successfully to:\\n{report_path}\\n\\nWould you like to open it now?"):
                import webbrowser
                webbrowser.open(report_path)
                
        except Exception as e:
            logging.getLogger(__name__).error("Failed to generate report: %s", e)
"""

c = c + "\n" + report_methods

with open("gui/pages/dashboard.py", "w", encoding="utf-8") as f:
    f.write(c)
print("Restored report methods")
