import customtkinter as ctk
import time
from gui.pages.scan_visualizer import ScanVisualizer

app = ctk.CTk()
app.geometry("800x600")

viz = ScanVisualizer(app)
viz.pack(fill="both", expand=True)

class MockResult:
    pass
scan_res = MockResult()
scan_res.state = type("State", (), {"value": "scanning"})()
scan_res.files_inspected = 1500
scan_res.processes_analyzed = 120
scan_res.suspicious_files = []

def step1():
    viz.update_progress(scan_res)
    app.after(2000, step2)

def step2():
    scan_res.state.value = "analyzing"
    viz.update_progress(scan_res)
    app.after(3000, step3)
    
def step3():
    scan_res.state.value = "threat_detected"
    scan_res.ml_executed = True
    viz.on_complete("WARNING", 0.61, scan_res)
    app.after(4000, app.destroy)

app.after(1000, step1)
app.mainloop()
