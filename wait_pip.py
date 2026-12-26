import time, os
log_path = "C:/Users/vasur/.gemini/antigravity/brain/faf52d1e-0e9e-4bd7-a544-ae23f2d0bfc1/.system_generated/tasks/task-3356.log"
while True:
    with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
        c = f.read()
        if "Successfully installed" in c or "Requirement already satisfied" in c:
            print("Installed!")
            break
        if "ERROR" in c:
            print("Failed!")
            break
    time.sleep(1)
