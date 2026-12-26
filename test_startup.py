import time, subprocess, sys

def measure_startup():
    start = time.time()
    p = subprocess.Popen([sys.executable, "app.py"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    first_window = None
    dashboard_interactive = None
    
    # Read output to detect markers
    while True:
        line = p.stdout.readline()
        if not line and p.poll() is not None:
            break
        if "Startup animation displayed" in line and first_window is None:
            first_window = time.time() - start
        if "MainWindow ready. Entering mainloop" in line and dashboard_interactive is None:
            dashboard_interactive = time.time() - start
            p.terminate()
            break
    
    return first_window, dashboard_interactive

results = []
for i in range(5):
    print(f"Run {i+1}...")
    w, d = measure_startup()
    results.append((w, d))
    time.sleep(1)

for i, (w, d) in enumerate(results):
    print(f"Run {i+1}: First Window: {w:.2f}s | Dashboard Interactive: {d:.2f}s")
avg_w = sum(w for w,d in results) / 5
avg_d = sum(d for w,d in results) / 5
print(f"Average: First Window: {avg_w:.2f}s | Dashboard Interactive: {avg_d:.2f}s")
