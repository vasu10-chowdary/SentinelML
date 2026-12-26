import customtkinter as ctk
import time
from gui.pages.scan_visualizer import ScanVisualizer
from PIL import ImageGrab

app = ctk.CTk()
app.geometry("1000x700")

viz = ScanVisualizer(app)
viz.pack(fill="both", expand=True)

class MockState:
    def __init__(self, val):
        self.value = val

class MockResult:
    def __init__(self):
        self.state = MockState("scanning")
        self.files_inspected = 1500
        self.processes_analyzed = 120
        self.suspicious_files = []
        self.ml_executed = True

scan_res = MockResult()

def step1():
    viz.update_progress(scan_res)
    app.after(1000, step2)

def step2():
    scan_res.state.value = "analyzing"
    viz.update_progress(scan_res)
    app.after(1500, step3)
    
def step3():
    # Take screenshot of scanning state
    app.update()
    img = ImageGrab.grab(bbox=(app.winfo_rootx(), app.winfo_rooty(), app.winfo_rootx() + app.winfo_width(), app.winfo_rooty() + app.winfo_height()))
    img.save("screenshot_scan.png")
    
    scan_res.state.value = "threat_detected"
    viz.on_complete("THREAT DETECTED", 0.95, scan_res)
    app.after(1000, step4)

def step4():
    # Take screenshot of result state
    app.update()
    img = ImageGrab.grab(bbox=(app.winfo_rootx(), app.winfo_rooty(), app.winfo_rootx() + app.winfo_width(), app.winfo_rooty() + app.winfo_height()))
    img.save("screenshot_threat.png")
    app.destroy()

app.after(500, step1)
app.mainloop()
