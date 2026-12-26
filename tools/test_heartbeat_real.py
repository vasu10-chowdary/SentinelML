"""
Measure main-thread heartbeat in real mainloop during scan.
"""

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gui.main_window import MainWindow
from ml.predictor import preload_model

def test_heartbeat_mainloop():
    preload_model(async_load=False)
    app = MainWindow()
    dash = app._pages.get("dashboard")
    
    # Trigger scan after background init finishes (4.0s)
    def trigger():
        print("Starting live scan in real mainloop after background init...")
        dash._on_scan()
        
    def check():
        max_gap = getattr(dash, "_heartbeat_gap_max", 0.0)
        print(f"Tracking: max heartbeat gap = {max_gap*1000:.1f}ms, scanning={dash._scanning}")
        if not dash._scanning and max_gap > 0:
            print(f"Scan finished! Final max heartbeat gap: {max_gap*1000:.1f}ms")
            app.after(500, app.destroy)
        else:
            app.after(1000, check)
        
    app.after(5000, trigger)
    app.after(6000, check)
    
    # Auto-quit after 35s max
    app.after(35000, app.destroy)
    
    app.mainloop()

if __name__ == "__main__":
    test_heartbeat_mainloop()
