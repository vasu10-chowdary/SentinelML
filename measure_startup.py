import subprocess
import time
import win32gui
import sys
import psutil

target = sys.argv[1] # 'python' or 'exe'
cmd = ["python", "app.py"] if target == "python" else [r"dist\SentinelML\SentinelML.exe"]

print(f"[*] Measuring launch time for {target}...")

t0 = time.time()
proc = subprocess.Popen(cmd)

# Wait for window
hwnd = None
deadline = time.time() + 60
while time.time() < deadline:
    found = []
    def cb(h, extra):
        if win32gui.IsWindowVisible(h):
            title = win32gui.GetWindowText(h)
            if "SentinelML" in title:
                extra.append(h)
    win32gui.EnumWindows(cb, found)
    if found:
        hwnd = found[0]
        break
    time.sleep(0.01)

t1 = time.time()
diff = t1 - t0

if hwnd:
    print(f"[+] Window visible at {diff:.2f} seconds")
else:
    print("[-] Window not found")

# Kill process
try:
    p = psutil.Process(proc.pid)
    for child in p.children(recursive=True):
        child.kill()
    p.kill()
except Exception as e:
    pass

sys.exit(0)
