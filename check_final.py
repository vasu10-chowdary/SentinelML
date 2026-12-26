import subprocess
import time

# Check what the actual TIMEOUT behavior is in the production context
# by confirming what the last log shows
import os
localappdata = os.environ.get("LOCALAPPDATA")
path = os.path.join(localappdata, "SentinelML", "logs", "app.log")
with open(path, "r", encoding="utf-8", errors="ignore") as f:
    lines = f.readlines()

# Find the last SentinelAI-related lines
ai_lines = [l for l in lines if "sentinel_ai" in l.lower() or "gemini" in l.lower() or "urllib3" in l.lower() or "TIMEOUT" in l or "AI Thread" in l]
for l in ai_lines[-30:]:
    print(l.strip().encode("ascii", "ignore").decode("ascii"))
