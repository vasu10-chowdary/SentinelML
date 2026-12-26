import time
log_path = "C:/Users/vasur/.gemini/antigravity/brain/faf52d1e-0e9e-4bd7-a544-ae23f2d0bfc1/.system_generated/tasks/task-4118.log"
for _ in range(120):
    try:
        with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
            c = f.read()
            if "Build complete!" in c or "completed successfully" in c or "ERROR" in c:
                lines = c.split("\n")
                for l in lines[-20:]:
                    print(l)
                break
    except: pass
    time.sleep(5)
else:
    print("Still building...")
