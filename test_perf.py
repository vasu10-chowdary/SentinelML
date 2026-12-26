import time
import subprocess
import os

print("Warming up OS cache...")
subprocess.run(["python", "-c", "import sys"], capture_output=True)

print("Measuring python app.py...")
t0 = time.time()
subprocess.run(["python", "app.py", "--no-animation"], capture_output=True)
print(f"app.py launch time: {time.time() - t0:.3f} seconds")
