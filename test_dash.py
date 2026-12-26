import customtkinter as ctk
import sys
import logging
from gui.pages.dashboard import DashboardPage
from gui.pages.sentinel_ai_page import SentinelAIPage
import config as cfg

root = ctk.CTk()
root.geometry("1000x800")
class FakeMain:
    def __init__(self):
        config_data = cfg.load()
        self.ai_copilot = None
        self._pages = {}
        
    def update_sidebar_status(self, a, b):
        pass

main_win = FakeMain()

try:
    dash = DashboardPage(root, config={})
    dash._main_window = main_win
    dash._build()
    dash.pack(fill="both", expand=True)
    dash.update_stats(1, 0, 0, 120)
    dash.update_threat_status("SAFE", 0.05)
    
    # Test fake scan
    class FakeRes:
        files_inspected = 120
        directories_inspected = 10
        processes_analyzed = 45
        suspicious_processes = 0
        suspicious_files = []
        ml_executed = True
        ml_probability = 0.05
        threat_level = "SAFE"
        class FakeState:
            value = "COMPLETED"
        state = FakeState()
        
    dash._on_scan_complete("SAFE", 0.05, FakeRes())
    
    print("Dashboard rendered successfully.")
except Exception as e:
    print(f"Error rendering dashboard: {e}")
    import traceback
    traceback.print_exc()

root.after(1000, root.destroy)
root.mainloop()
