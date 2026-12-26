import time
import subprocess
print("Starting app...")
p = subprocess.Popen(["python", "app.py"])
time.sleep(10)
p.terminate()
print("App terminated.")
