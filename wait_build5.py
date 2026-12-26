import time
log_path = "C:/Users/vasur/.gemini/antigravity/brain/faf52d1e-0e9e-4bd7-a544-ae23f2d0bfc1/.system_generated/tasks/task-3865.log"
for _ in range(120):
    try:
        with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
            c = f.read()
            if "completed successfully" in c:
                print("Build completed successfully")
                break
    except: pass
    time.sleep(3)
else:
    print("Timeout waiting for build")
