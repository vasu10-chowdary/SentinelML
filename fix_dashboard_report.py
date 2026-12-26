import os

with open('gui/pages/dashboard.py', 'r', encoding='utf-8') as f:
    content = f.read()

old_report_code = """    def _generate_incident_report(self) -> None:
        try:
            ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")"""

new_report_code = """    def _generate_incident_report(self) -> None:
        import tkinter.messagebox
        include_ai = False
        if hasattr(self._main_window, 'ai_copilot') and self._main_window.ai_copilot.status == "READY":
            if self._last_scan_result:
                include_ai = tkinter.messagebox.askyesno("SentinelAI", "Include an AI-generated summary in this report? (This may take a few seconds)")

        if include_ai:
            self._ai_desc.configure(text="Generating AI report summary...", text_color=C["blue"])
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
            if ai_summary is not None:
                self._ai_desc.configure(text="AI summary complete.", text_color=C["text"])
            ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")"""

if "_do_generate_report" not in content:
    content = content.replace(old_report_code, new_report_code)
    
    # inject the ai summary write
    write_code = """            if ai_summary:
                report += f"\\nSENTINELAI ANALYSIS\\n"
                report += f"-------------------\\n"
                report += f"{ai_summary}\\n\\n"
                report += f"AI-generated explanation based on SentinelML scan data.\\n"
                
            with open(report_path, "w", encoding="utf-8") as f:"""
            
    content = content.replace('            with open(report_path, "w", encoding="utf-8") as f:', write_code)

with open('gui/pages/dashboard.py', 'w', encoding='utf-8') as f:
    f.write(content)
