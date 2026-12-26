import subprocess, time
print("Launching EXE to generate logs...")
p = subprocess.Popen(["dist/SentinelML.exe"])
time.sleep(5)
p.terminate()
print("Terminated.")
