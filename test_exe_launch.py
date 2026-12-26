import time, subprocess
print("Measuring EXE launch...")
start = time.time()
p = subprocess.Popen(["dist/SentinelML.exe"])
time.sleep(2)
p.terminate()
print("Terminated.")
