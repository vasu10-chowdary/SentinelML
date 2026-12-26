"""
Visual audit harness — runs ScanVisualizer standalone with a mock scan
that progresses through all stages, and takes a screenshot at each stage.
No UI automation, no fragile coordinate clicking.
Screenshots go to the artifacts directory.
"""
import sys, os, time, math, threading
sys.path.insert(0, r"C:\Users\vasur\Desktop\SentinalMl")
os.chdir(r"C:\Users\vasur\Desktop\SentinalMl")

ARTIFACT = r"C:\Users\vasur\.gemini\antigravity\brain\faf52d1e-0e9e-4bd7-a544-ae23f2d0bfc1"

import customtkinter as ctk
import tkinter as tk
import mss, mss.tools

from gui.pages.scan_visualizer import ScanVisualizer

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("dark-blue")

root = ctk.CTk()
root.title("SentinelML V2 — Visual Audit")
root.geometry("1280x800")

# Add a mock _generate_incident_report so the button wires up
root._generate_incident_report = lambda: None

viz = ScanVisualizer(root, on_close=root.destroy)
viz.pack(fill="both", expand=True)

shot_idx = [0]

def screenshot(name):
    """Grab the whole screen and save."""
    root.update()
    time.sleep(0.3)
    path = os.path.join(ARTIFACT, name)
    with mss.mss() as sct:
        m = sct.monitors[1]
        img = sct.grab(m)
        mss.tools.to_png(img.rgb, img.size, output=path)
    print(f"[SHOT] {name}")
    return path

# ── Mock scan result ──────────────────────────────────────────────────────
class MockState:
    def __init__(self, val): self.value = val

class MockResult:
    def __init__(self):
        self.state            = MockState("scanning")
        self.files_inspected  = 0
        self.processes_analyzed = 0
        self.suspicious_files = []
        self.ml_executed      = True
        self.ml_probability   = 0.61
        self.elapsed_seconds  = 0.0

res = MockResult()

# ── Drive the timeline from a background thread ────────────────────────────
def run_sequence():
    time.sleep(1.5)

    # -- Stage 1: RAW TELEMETRY (already set at start)
    root.after(0, lambda: screenshot("ss1_raw_telemetry.png"))
    time.sleep(2)

    # -- Stage 2: Process Analysis
    res.state.value = "scanning"
    res.processes_analyzed = 322
    root.after(0, lambda: viz.update_progress(res))
    time.sleep(0.5)
    root.after(0, lambda: screenshot("ss2_process_analysis.png"))
    time.sleep(2)

    # -- Stage 3: Filesystem Analysis
    res.files_inspected = 48451
    root.after(0, lambda: viz.update_progress(res))
    time.sleep(0.5)
    root.after(0, lambda: screenshot("ss3_filesystem_analysis.png"))
    time.sleep(2)

    # -- Stage 4: ANALYZING → FEATURE_EXTRACTION
    res.state.value = "analyzing"
    root.after(0, lambda: viz.update_progress(res))
    time.sleep(0.5)
    root.after(0, lambda: screenshot("ss4_feature_extraction.png"))
    time.sleep(2)

    # Wait for STANDARD_SCALER transition (happens in _animate after 0.8s)
    time.sleep(1.5)
    root.after(0, lambda: screenshot("ss5_standard_scaler.png"))
    time.sleep(1.5)

    # Wait for RANDOM_FOREST transition
    time.sleep(1.5)
    root.after(0, lambda: screenshot("ss6_random_forest.png"))
    time.sleep(2)

    # -- Stage 5: COMPLETE → WARNING
    res.state.value = "threat_detected"
    res.elapsed_seconds = 47.3
    root.after(0, lambda: viz.on_complete("WARNING", 0.61, res))
    time.sleep(1.2)
    root.after(0, lambda: screenshot("ss7_warning_result.png"))
    time.sleep(2)

    print("All screenshots taken. Closing.")
    root.after(0, root.destroy)

t = threading.Thread(target=run_sequence, daemon=True)
t.start()
root.mainloop()
print("Done.")
