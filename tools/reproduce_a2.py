"""
Run 3 Full Scans from Source to verify Part A fixes.
Reports per run: total time, per-phase times, files/dirs inspected, verdict, probability.
"""

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scanner.scan_engine import ScanEngine, ScanType, ScanState

def verify_3_scans():
    print("=" * 60)
    print("VERIFICATION: 3 Full Scans from Source (After Fixes)")
    print("=" * 60)
    
    results = []
    engine = ScanEngine()
    
    for run_idx in range(1, 4):
        print(f"\n--- Run {run_idx}/3 ---")
        t0 = time.time()
        
        last_phase = ""
        phase_times = {}
        t_phase = time.time()
        
        def progress(r):
            nonlocal last_phase, t_phase
            p = getattr(r, "current_phase", "")
            if p and p != last_phase:
                now = time.time()
                if last_phase:
                    phase_times[last_phase] = now - t_phase
                last_phase = p
                t_phase = now
                
        res = engine.scan(ScanType.FULL, progress_callback=progress)
        total_time = time.time() - t0
        now = time.time()
        if last_phase:
            phase_times[last_phase] = now - t_phase
            
        run_data = {
            "run": run_idx,
            "total_time": total_time,
            "phase_times": phase_times,
            "files_inspected": res.files_inspected,
            "dirs_inspected": res.directories_inspected,
            "threat_level": res.threat_level,
            "probability": res.ml_probability,
            "phase_progress": getattr(res, "phase_progress", ""),
            "visibility": res.visibility,
        }
        results.append(run_data)
        print(f"Run {run_idx} finished in {total_time:.2f}s:")
        for p, d in phase_times.items():
            print(f"  {p}: {d:.2f}s")
        print(f"  Files inspected: {res.files_inspected:,}, Dirs: {res.directories_inspected:,}")
        print(f"  Processes analyzed: {res.processes_analyzed}")
        print(f"  Verdict: {res.threat_level} (prob={res.ml_probability:.4f})")
        print(f"  Final progress label: {res.phase_progress}")
        print(f"  Visibility: {res.visibility}")
        
    return results

if __name__ == "__main__":
    verify_3_scans()
