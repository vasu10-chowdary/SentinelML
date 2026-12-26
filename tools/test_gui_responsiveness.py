"""
Test GUI main-thread responsiveness and heartbeat during a scan.
"""

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gui.main_window import MainWindow

def test_gui():
    print("Launching GUI to test heartbeat during scan...")
    app = MainWindow()
    
    # Switch to dashboard
    dash = app._pages.get("dashboard")
    if not dash:
        print("Dashboard not found!")
        sys.exit(1)
        
    # Start scan
    print("Triggering Fast Live Scan...")
    dash._on_scan()
    
    max_gap = 0.0
    t0 = time.time()
    last_tick = time.time()
    
    # Pump event loop for up to 25 seconds or until scan completes
    while time.time() - t0 < 25.0:
        now = time.time()
        gap = now - last_tick
        if gap > max_gap:
            max_gap = gap
        last_tick = now
        
        app.update_idletasks()
        app.update()
        time.sleep(0.01)
        
        if not dash._scanning:
            print("Scan completed!")
            break
            
    if dash._scanning:
        print("Cancelling scan...")
        dash.cancel_scan()
        for _ in range(30):
            app.update_idletasks()
            app.update()
            time.sleep(0.05)
            if not dash._scanning:
                break
                
    app.destroy()
    print(f"Max observed main-thread event pump gap: {max_gap*1000:.1f}ms")
    print(f"Dashboard tracked max gap: {getattr(dash, '_heartbeat_gap_max', 0.0)*1000:.1f}ms")

if __name__ == "__main__":
    test_gui()
