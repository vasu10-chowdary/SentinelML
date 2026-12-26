import subprocess
import sys
import json
import time

def run_benchmarks():
    modes = ["always", "none", "every_10"]
    data = {}

    print("=" * 80)
    print("C3: Cost of time.sleep(0.001) in Process Phase (3 runs each)")
    print("=" * 80)

    for mode in modes:
        data[mode] = []
        print(f"\n[Benchmarking Variant: {mode}]")
        for r in range(1, 4):
            t0 = time.time()
            res = subprocess.run(
                [sys.executable, "tools/measure_c3_worker.py", mode, "50"],
                capture_output=True,
                text=True
            )
            elapsed = time.time() - t0
            if res.returncode != 0:
                print(f"Run {r} FAILED: {res.stderr}")
                continue
            
            # Find the JSON line
            json_line = None
            for line in res.stdout.strip().splitlines():
                if line.startswith("{") and line.endswith("}"):
                    json_line = line
                    break
            
            if json_line:
                entry = json.loads(json_line)
                data[mode].append(entry)
                print(f"  Run {r}: duration={entry['duration']:.2f}s | ticks={entry['count']} | mean={entry['mean']:.1f}ms | p95={entry['p95']:.1f}ms | max={entry['max']:.1f}ms")
            else:
                print(f"  Run {r}: No JSON parsed. Raw: {res.stdout[:200]}")
            time.sleep(1.0)

    print("\n" + "=" * 80)
    print("FINAL C3 COMPARISON TABLE")
    print("=" * 80)
    print(f"{'Variant':<12} | {'Run 1':<8} | {'Run 2':<8} | {'Run 3':<8} | {'Mean Dur':<9} | {'Mean Tick':<10} | {'p95 Tick':<9} | {'Max Tick':<9}")
    print("-" * 80)
    for mode in modes:
        if not data[mode]:
            continue
        durs = [x['duration'] for x in data[mode]]
        means = [x['mean'] for x in data[mode]]
        p95s = [x['p95'] for x in data[mode]]
        maxs = [x['max'] for x in data[mode]]
        avg_dur = sum(durs) / len(durs)
        avg_mean_tick = sum(means) / len(means)
        avg_p95_tick = sum(p95s) / len(p95s)
        worst_max_tick = max(maxs)
        print(f"{mode:<12} | {durs[0]:<8.2f} | {durs[1]:<8.2f} | {durs[2]:<8.2f} | {avg_dur:<9.2f} | {avg_mean_tick:<10.1f} | {avg_p95_tick:<9.1f} | {worst_max_tick:<9.1f}")
    print("=" * 80)

if __name__ == "__main__":
    run_benchmarks()
