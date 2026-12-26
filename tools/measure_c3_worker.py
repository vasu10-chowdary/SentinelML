import os
import sys
import time
import json
import threading
import tkinter as tk
import numpy as np

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from scanner.live_scanner import LiveScanner

def main():
    yield_mode = sys.argv[1] if len(sys.argv) > 1 else "always"
    timer_period_ms = int(sys.argv[2]) if len(sys.argv) > 2 else 50
    os.environ["SENTINELML_YIELD_MODE"] = yield_mode

    root = tk.Tk()
    root.withdraw()

    intervals = []
    last_tick = [time.perf_counter()]
    scan_done = threading.Event()
    scan_duration = [0.0]
    features_out = []

    def tick():
        now = time.perf_counter()
        delta_ms = (now - last_tick[0]) * 1000.0
        intervals.append(delta_ms)
        last_tick[0] = now
        if not scan_done.is_set():
            root.after(timer_period_ms, tick)
        else:
            root.destroy()

    def worker():
        scanner = LiveScanner()
        t0 = time.time()
        res = scanner.scan_system()
        scan_duration[0] = time.time() - t0
        features_out.append(res)
        scan_done.set()

    th = threading.Thread(target=worker, daemon=True)
    th.start()

    root.after(timer_period_ms, tick)
    root.mainloop()
    th.join()

    # Drop the first 2 ticks during startup
    arr = np.array(intervals[2:]) if len(intervals) > 2 else np.array([timer_period_ms])
    mean_val = float(np.mean(arr))
    p95_val = float(np.percentile(arr, 95))
    max_val = float(np.max(arr))

    out = {
        "yield_mode": yield_mode,
        "duration": scan_duration[0],
        "count": len(arr),
        "mean": mean_val,
        "p95": p95_val,
        "max": max_val
    }
    print(json.dumps(out))

if __name__ == "__main__":
    main()
