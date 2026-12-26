import time
import subprocess
t0 = time.time()
subprocess.run(["python", "app.py", "--no-animation"])
print(f"Total run time: {time.time()-t0:.3f}s")
