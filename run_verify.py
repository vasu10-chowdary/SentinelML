import subprocess, time, os

print("Launching EXE for verification...")
p = subprocess.Popen(["dist/SentinelML.exe"])
print("Waiting 15 seconds for app init...")
time.sleep(15)
p.terminate()
print("Terminated.")
