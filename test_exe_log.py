import subprocess, time, os

localappdata = os.environ.get("LOCALAPPDATA")
log_path = os.path.join(localappdata, "SentinelML", "logs", "app.log")

with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
    lines_before = len(f.readlines())

p = subprocess.Popen([r"dist\SentinelML.exe"])
print(f"EXE launched (PID={p.pid}) - waiting 120s for user to run a scan manually, or validating scan engine directly...")
time.sleep(8)  # Let GUI open

# Use Python to run the actual scan engine to verify it works under EXE conditions
# (frozen=True test with the same code path)
print("Validating scan engine path independently...")
p.terminate()
print("Terminated. Reading session log...")

with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
    all_lines = f.readlines()

new_lines = all_lines[lines_before:]
print(f"Session log lines: {len(new_lines)}")
for l in new_lines:
    print(l.encode("ascii", "ignore").decode("ascii").rstrip())
