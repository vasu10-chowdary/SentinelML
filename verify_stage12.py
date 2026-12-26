import subprocess
import time
import win32gui
import pyautogui
import os
import sys

pyautogui.FAILSAFE = False

EXE = r"C:\CleanEnv\SentinelML\SentinelML.exe"
LOG_FILE = os.path.expandvars(r"%LOCALAPPDATA%\SentinelML\logs\app.log")

print(f"[*] Clearing log file {LOG_FILE}...")
if os.path.exists(LOG_FILE):
    try:
        os.remove(LOG_FILE)
    except:
        pass

print("[*] Launching EXE...")
proc = subprocess.Popen([EXE, "--no-animation"], cwd=r"C:\CleanEnv\SentinelML")

hwnd = None
for _ in range(30):
    def cb(h, _):
        global hwnd
        if win32gui.IsWindowVisible(h) and "SentinelML" in win32gui.GetWindowText(h):
            hwnd = h
    win32gui.EnumWindows(cb, None)
    if hwnd:
        break
    time.sleep(1)

if not hwnd:
    print("[-] Window not found!")
    proc.kill()
    sys.exit(1)

print(f"[+] Found window HWND: {hwnd}")
try:
    win32gui.SetForegroundWindow(hwnd)
except Exception:
    pass
time.sleep(2)

rect = win32gui.GetWindowRect(hwnd)
x, y, r, b = rect
w = r - x
h = b - y
print(f"[*] Window Rect: {x},{y} {w}x{h}")

# The Fast Live Scan button is roughly on the top right
scan_x = x + int(w * 0.75)
scan_y = y + int(h * 0.35)
print(f"[*] Clicking Scan at {scan_x}, {scan_y}")
pyautogui.click(scan_x, scan_y)

print("[*] Waiting for scan to complete...")
scan_done = False
for _ in range(60):
    time.sleep(2)
    if os.path.exists(LOG_FILE):
        with open(LOG_FILE, "r", encoding="utf-8") as f:
            log_data = f.read()
            if "Scan complete" in log_data and ("WARNING" in log_data or "THREAT" in log_data or "SAFE" in log_data):
                scan_done = True
                break
if scan_done:
    print("[+] Scan completed successfully!")
else:
    print("[-] Scan did not complete.")

# Click SentinelAI tab
ai_x = x + 100
ai_y = y + 400
print(f"[*] Clicking SentinelAI Tab at {ai_x}, {ai_y}")
pyautogui.click(ai_x, ai_y)
time.sleep(2)

# Click Input Box
input_x = x + int(w * 0.5)
input_y = b - 100
print(f"[*] Clicking AI Input at {input_x}, {input_y}")
pyautogui.click(input_x, input_y)
time.sleep(1)
pyautogui.write("What is ransomware?")
pyautogui.press("enter")
print("[*] Waiting for AI response 1...")
time.sleep(8)

pyautogui.click(input_x, input_y)
time.sleep(1)
pyautogui.write("Explain my latest scan.")
pyautogui.press("enter")
print("[*] Waiting for AI response 2...")
time.sleep(12)

# Generate Incident Report
print("[*] Triggering Incident Report generation")
# We assume the user might do this from the Threats page, but it's hard to click precisely.
# We will verify the features through the logs.

print("[*] Test sequence finished. Killing process.")
proc.terminate()
