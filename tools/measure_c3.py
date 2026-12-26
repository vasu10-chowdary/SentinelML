"""
Measure C3: Cost of time.sleep(0.001) in Process Phase
Evaluates 3 variants across 3 runs each:
1. always: yield on every process
2. none: no yields
3. every_10: yield on every 10th process

Measures:
- Process phase time (s)
- Max inter-tick interval (ms) on main thread timer (period 50ms)
- Mean and p95 interval (ms)
"""

import os
import sys
import time
import threading
import tkinter as tk
import numpy as np

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from scanner.live_scanner import LiveScanner


def run_single_process_scan(yield_mode: str, timer_period_ms: int = 50):
    os.environ["SENTINELML_YIELD_MODE"] = yield_mode
    scanner = LiveScanner()
    
    root = tk.Tk()
    root.withdraw() # Headless Tk window
    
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
            root.quit()

    def worker():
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
    root.destroy()

    arr = np.array(intervals[1:]) if len(intervals) > 1 else np.array([timer_period_ms])
    mean_val = float(np.mean(arr))
    p95_val = float(np.percentile(arr, 95))
    max_val = float(np.max(arr))
    
    return scan_duration[0], len(arr), mean_val, p95_val, max_val


def main():
    modes = ["always", "none", "every_10"]
    results = {}
    
    print("=" * 70)
    print("C3: Measuring Cost of Process Phase Yields (3 runs each)")
    print("=" * 70)

    for mode in modes:
        results[mode] = []
        print(f"\n--- Testing mode: {mode} ---")
        for r in range(1, 4):
            dur, count, mean_i, p95_i, max_i = run_single_process_scan(mode, timer_period_ms=50)
            print(f"Run {r}: duration={dur:.2f}s | timer ticks={count} | mean={mean_i:.1f}ms | p95={p95_i:.1f}ms | max={max_i:.1f}ms")
            results[mode].append({
                "run": r,
                "duration": dur,
                "count": count,
                "mean": mean_i,
                "p95": p95_i,
                "max": max_i
            })
            time.sleep(0.5)

    print("\n" + "=" * 70)
    print("SUMMARY TABLE: C3 PROCESS PHASE YIELD VARIANTS")
    print("=" * 70)
    print(f"{'Variant':<12} | {'Run 1 (s)':<10} | {'Run 2 (s)':<10} | {'Run 3 (s)':<10} | {'Avg Dur (s)':<12} | {'Max Tick (ms)':<14}")
    print("-" * 75)
    for mode in modes:
        durs = [x["duration"] for x in results[mode]]
        max_ticks = max(x["max"] for x in results[mode])
        avg_dur = sum(durs) / len(durs)
        print(f"{mode:<12} | {durs[0]:<10.2f} | {durs[1]:<10.2f} | {durs[2]:<10.2f} | {avg_dur:<12.2f} | {max_ticks:<14.1f}")
    print("=" * 70)


if __name__ == "__main__":
    main()
