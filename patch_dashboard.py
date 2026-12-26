import codecs

with open("gui/pages/dashboard.py", "r", encoding="utf-8") as f:
    content = f.read()

# 1. Import visualizer at top
if "from gui.pages.scan_visualizer import ScanVisualizer" not in content:
    content = content.replace("import threading\n", "import threading\nfrom gui.pages.scan_visualizer import ScanVisualizer\n")

# 2. Modify _on_scan to create visualizer
old_on_scan = """    def _on_scan(self) -> None:
        \"\"\"Triggered by Fast Live Scan button. Runs scanner + ML in background thread.\"\"\"
        if self._scanning:
            log.warning("Scan already in progress")
            return
        
        log.info("User initiated Fast Live Scan")
        self._scanning = True
        self._scan_btn.configure(text="⚡ Scanning…", state="disabled")
        
        # Run scan in background thread to keep GUI responsive
        thread = threading.Thread(target=self._run_scan_thread, daemon=True, name="ScanThread")
        thread.start()"""

new_on_scan = """    def _close_visualizer(self):
        if getattr(self, "visualizer", None):
            self.visualizer.place_forget()
            self.visualizer = None

    def _on_scan(self) -> None:
        \"\"\"Triggered by Fast Live Scan button. Runs scanner + ML in background thread.\"\"\"
        if self._scanning:
            log.warning("Scan already in progress")
            return
        
        log.info("User initiated Fast Live Scan")
        self._scanning = True
        self._scan_btn.configure(text="⚡ Scanning…", state="disabled")
        
        self.visualizer = ScanVisualizer(self, on_close=self._close_visualizer)
        self.visualizer.place(relx=0, rely=0, relwidth=1, relheight=1)
        
        # Run scan in background thread to keep GUI responsive
        thread = threading.Thread(target=self._run_scan_thread, daemon=True, name="ScanThread")
        thread.start()"""
content = content.replace(old_on_scan, new_on_scan)

# 3. Modify _update_scan_progress
old_update = """    def _update_scan_progress(self, scan_result) -> None:
        \"\"\"Update GUI with real-time scan progress (called from main thread).\"\"\"
        try:
            # Update status description with progress"""
            
new_update = """    def _update_scan_progress(self, scan_result) -> None:
        \"\"\"Update GUI with real-time scan progress (called from main thread).\"\"\"
        try:
            if getattr(self, "visualizer", None):
                self.visualizer.update_progress(scan_result)
                
            # Update status description with progress"""
content = content.replace(old_update, new_update)

# 4. Modify _on_scan_complete
old_complete = """    def _on_scan_complete(self, threat_level: str, probability: float, scan_result=None) -> None:
        \"\"\"Called from main thread when scan completes successfully.\"\"\"
        self._scanning = False"""

new_complete = """    def _on_scan_complete(self, threat_level: str, probability: float, scan_result=None) -> None:
        \"\"\"Called from main thread when scan completes successfully.\"\"\"
        self._scanning = False
        if getattr(self, "visualizer", None):
            self.visualizer.on_complete(threat_level, probability, scan_result)"""
content = content.replace(old_complete, new_complete)

# 5. Modify _on_scan_error
old_error = """    def _on_scan_error(self, error_msg: str, scan_result=None) -> None:
        \"\"\"Called from main thread when scan fails - CRITICAL: NEVER show SAFE after error.\"\"\"
        self._scanning = False"""

new_error = """    def _on_scan_error(self, error_msg: str, scan_result=None) -> None:
        \"\"\"Called from main thread when scan fails - CRITICAL: NEVER show SAFE after error.\"\"\"
        self._scanning = False
        if getattr(self, "visualizer", None):
            self.visualizer.on_complete("ERROR", 0.0, scan_result, error=error_msg)"""
content = content.replace(old_error, new_error)


with open("gui/pages/dashboard.py", "w", encoding="utf-8") as f:
    f.write(content)

print("dashboard.py patched")
