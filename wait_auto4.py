import time, os
log_path = "C:/Users/vasur/.gemini/antigravity/brain/faf52d1e-0e9e-4bd7-a544-ae23f2d0bfc1/.system_generated/tasks/task-3664.log"
while True:
    with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
        if "Terminated." in f.read():
            print("Done")
            break
    time.sleep(2)
