import sys, os, subprocess, time

localappdata = os.environ.get("LOCALAPPDATA")
log_path = os.path.join(localappdata, "SentinelML", "logs", "app.log")

with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
    before = len(f.readlines())

p = subprocess.Popen(["python", "app.py"])
time.sleep(10)
p.terminate()
time.sleep(1)

with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
    all_lines = f.readlines()

new = all_lines[before:]
print(f"New log lines: {len(new)}")
for l in new:
    s = l.encode("ascii", "ignore").decode("ascii").strip()
    if s:
        print(s)
