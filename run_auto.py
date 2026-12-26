import subprocess
import time

print("Launching EXE...")
p = subprocess.Popen(["dist/SentinelML.exe"])
print("Waiting 15 seconds for auto-trigger...")
time.sleep(15)
p.terminate()
print("Terminated.")
