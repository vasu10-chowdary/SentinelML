import time
import subprocess

p = subprocess.Popen(["python", "app.py"])
time.sleep(5)
p.terminate()
print("App executed and terminated successfully.")
