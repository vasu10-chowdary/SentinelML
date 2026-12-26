with open('gui/pages/dashboard.py', 'r', encoding='utf-8') as f:
    content = f.read()

# Replace _generate_incident_report
import re

old_func = """    def _generate_incident_report(self) -> None:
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
            log.error("Failed to generate report: %s", e)"""

new_func = """    def _generate_incident_report(self) -> None:
        try:
            ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            default_name = f"SentinelML_Incident_Report_{ts}.txt"
            
            import tkinter.filedialog
            import os
            
            # Use native Windows Save As dialog
            report_path = tkinter.filedialog.asksaveasfilename(
                title="Save SentinelML Incident Report",
                initialfile=default_name,
                defaultextension=".txt",
                filetypes=[("Text files", "*.txt"), ("PDF files", "*.pdf"), ("JSON files", "*.json"), ("All files", "*.*")]
            )
            
            if not report_path:
                return  # User cancelled
                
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
                report += f"SCAN STATISTICS\\n"
                report += f"---------------\\n"
                report += f"Status: Not available (Simulated/Demo or No data)\\n"
                
            with open(report_path, "w", encoding="utf-8") as f:
                f.write(report)
                
            import tkinter.messagebox
            # Ask user if they want to open the report
            if tkinter.messagebox.askyesno("Report Saved", f"Report saved successfully to:\\n{report_path}\\n\\nWould you like to open it now?"):
                import webbrowser
                webbrowser.open(report_path)
                
        except Exception as e:
            log.error("Failed to generate report: %s", e)"""

content = content.replace(old_func, new_func)

with open('gui/pages/dashboard.py', 'w', encoding='utf-8') as f:
    f.write(content)

print("Updated dashboard report generation.")
