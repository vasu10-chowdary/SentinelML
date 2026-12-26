import subprocess, time, os

localappdata = os.environ.get("LOCALAPPDATA")
log_path = os.path.join(localappdata, "SentinelML", "logs", "app.log")

# Capture log line count before launch
try:
    with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
        lines_before = f.readlines()
except:
    lines_before = []

print(f"Log lines before: {len(lines_before)}")

p = subprocess.Popen([r"dist\SentinelML.exe"])
print(f"EXE launched (PID={p.pid})")
time.sleep(22)

# Read new log lines from this session
with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
    lines_after = f.readlines()

new_lines = lines_after[len(lines_before):]
print(f"\n=== EXE STARTUP LOG ({len(new_lines)} new lines) ===")
for l in new_lines:
    print(l.encode("ascii", "ignore").decode("ascii").rstrip())

# Check for critical errors
errors = [l for l in new_lines if any(x in l for x in ["ERROR", "CRITICAL", "Traceback", "ModuleNotFoundError", "AttributeError", "FileNotFoundError"])]
print(f"\n=== ERRORS FOUND: {len(errors)} ===")
for e in errors:
    print(e.encode("ascii", "ignore").decode("ascii").rstrip())

p.terminate()
print("\nEXE terminated.")
