import subprocess
import time

print("Launching EXE...")
p = subprocess.Popen(["dist/SentinelML.exe"])
print("Waiting 45 seconds for auto-trigger...")
time.sleep(45)
p.terminate()
print("Terminated.")
