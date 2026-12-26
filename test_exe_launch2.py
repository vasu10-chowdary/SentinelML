import time, os, subprocess

log_path = "C:/Users/vasur/.gemini/antigravity/brain/faf52d1e-0e9e-4bd7-a544-ae23f2d0bfc1/.system_generated/tasks/task-3363.log"
print("Waiting for build to finish...")

while True:
    with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
        c = f.read()
        if "Build complete!" in c or "Building EXE from EXE-00.toc completed successfully" in c:
            print("Build Finished!")
            break
        if "ERROR" in c and "failed" in c.lower():
            print("Build Failed!")
            exit(1)
    time.sleep(2)

print("\nLaunching dist/SentinelML.exe to verify...")
start = time.time()
p = subprocess.Popen(["dist/SentinelML.exe"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)

try:
    # Wait a few seconds to see if it crashes instantly
    p.wait(timeout=10)
    out, err = p.communicate()
    print("Process exited prematurely!")
    print("Return code:", p.returncode)
    print("Stderr:", err.decode("utf-8", errors="ignore"))
except subprocess.TimeoutExpired:
    print("Process is running stably after 10 seconds. Terminating...")
    p.terminate()
    print("Launch verified. No immediate ModuleNotFoundError.")
