import time
log_path = "C:/Users/vasur/.gemini/antigravity/brain/faf52d1e-0e9e-4bd7-a544-ae23f2d0bfc1/.system_generated/tasks/task-3814.log"
for _ in range(60):
    try:
        with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
            c = f.read()
            if "completed successfully" in c:
                print("Done")
                break
    except: pass
    time.sleep(2)
else:
    print("Timeout")
