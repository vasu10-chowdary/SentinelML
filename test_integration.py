import subprocess
import time
import os

localappdata = os.environ.get("LOCALAPPDATA")
log_path = os.path.join(localappdata, "SentinelML", "logs", "app.log")

with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
    lines_before = len(f.readlines())

print("Launching Python source app to test the new scan visualizer...")
p = subprocess.Popen(["python", "app.py"])
time.sleep(15)  # Let GUI open
print("Assuming user clicked Fast Live Scan...")
time.sleep(25)  # Wait for scan to finish (real scan takes ~10-15s)

p.terminate()
print("Terminated. Reading session log...")

with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
    all_lines = f.readlines()

new_lines = all_lines[lines_before:]
print(f"Session log lines: {len(new_lines)}")
for l in new_lines:
    if "Scan stats" in l or "Scan complete" in l or "Sentinel" in l or "ERROR" in l or "WARNING" in l or "CRITICAL" in l:
        print(l.encode("ascii", "ignore").decode("ascii").rstrip())
