import psutil
import time

attrs_with = ["pid", "name", "exe", "ppid", "num_threads", "num_handles", "status"]
attrs_without = ["pid", "name", "exe", "ppid", "num_threads", "num_handles"]

print("Timing psutil.process_iter WITH status:")
times_with = []
for i in range(3):
    t0 = time.perf_counter()
    procs = list(psutil.process_iter(attrs_with))
    dur = time.perf_counter() - t0
    times_with.append(dur)
    print(f"  Run {i+1}: {dur:.4f}s ({len(procs)} processes)")

print("\nTiming psutil.process_iter WITHOUT status:")
times_without = []
for i in range(3):
    t0 = time.perf_counter()
    procs = list(psutil.process_iter(attrs_without))
    dur = time.perf_counter() - t0
    times_without.append(dur)
    print(f"  Run {i+1}: {dur:.4f}s ({len(procs)} processes)")

print("\nSummary:")
mean_with = sum(times_with) / 3
mean_without = sum(times_without) / 3
print(f"With status:    mean = {mean_with:.4f}s (runs: {[round(x, 4) for x in times_with]})")
print(f"Without status: mean = {mean_without:.4f}s (runs: {[round(x, 4) for x in times_without]})")
print(f"Difference:     {mean_with - mean_without:.4f}s saved ({((mean_with - mean_without)/mean_with)*100:.1f}% faster)")
