"""
Automated visual audit: launch the app, click scan, take screenshots at each stage.
All screenshots saved to the artifacts directory.
"""
import subprocess, time, os, sys
import mss, mss.tools
import pyautogui

ARTIFACT_DIR = r"C:\Users\vasur\.gemini\antigravity\brain\faf52d1e-0e9e-4bd7-a544-ae23f2d0bfc1"
os.makedirs(ARTIFACT_DIR, exist_ok=True)

def shot(name):
    path = os.path.join(ARTIFACT_DIR, name)
    with mss.mss() as sct:
        # Grab primary monitor
        monitor = sct.monitors[1]
        img = sct.grab(monitor)
        mss.tools.to_png(img.rgb, img.size, output=path)
    print(f"  Screenshot saved: {path}")
    return path

print("Step 1: Launching SentinelML application...")
p = subprocess.Popen(
    ["python", "app.py"],
    cwd=r"C:\Users\vasur\Desktop\SentinalMl"
)
print(f"  PID={p.pid}, waiting 12s for full startup...")
time.sleep(12)

print("Step 2: Taking Screenshot 1 — Dashboard (pre-scan)...")
shot("ss1_dashboard.png")

print("Step 3: Clicking Fast Live Scan button...")
# Find and click the scan button via image or coordinate search
# The button should be near top-right of the main content area
# Let's try to find the window first
import ctypes
hwnd = None
def enum_callback(h, _):
    global hwnd
    title = ctypes.create_unicode_buffer(256)
    ctypes.windll.user32.GetWindowTextW(h, title, 256)
    if "SentinelML" in title.value:
        hwnd = h
ctypes.windll.user32.EnumWindows(ctypes.WINFUNCALLBACK(enum_callback), 0)

# Use pyautogui to click the scan button by looking for teal text
# The button text is "Fast Live Scan"
try:
    btn = pyautogui.locateOnScreen(None, confidence=0.8)
except:
    pass

# Fallback: find by color/text scan
# Instead, use pyautogui.hotkey or direct coordinate click
# The window is 1000x640 minimum; button is in the status card, roughly at 80% width, 25% height
pyautogui.click(pyautogui.size()[0]//2 + 200, 200)
time.sleep(0.5)

# Take screenshot right after scan starts
print("Step 4: Taking Screenshot 2 — RAW TELEMETRY stage...")
time.sleep(2)
shot("ss2_raw_telemetry.png")

print("Step 5: Taking Screenshot 3 — PROCESS/FILESYSTEM stage...")
time.sleep(3)
shot("ss3_process_filesystem.png")

print("Step 6: Taking Screenshot 4 — FEATURE EXTRACTION stage...")
time.sleep(4)
shot("ss4_feature_extraction.png")

print("Step 7: Taking Screenshot 5 — ML stage (Scaler/Forest)...")
time.sleep(3)
shot("ss5_ml_stage.png")

print("Step 8: Waiting for scan to complete...")
time.sleep(30)

print("Step 9: Taking Screenshot 6 — FINAL RESULT...")
shot("ss6_final_result.png")

print("Step 10: Done. Terminating app.")
p.terminate()
print("COMPLETE")
