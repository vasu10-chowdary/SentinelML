"""Script to measure heartbeat gaps with visualizer at 30fps, 15fps, and paused.
"""
import json
import os
import subprocess
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

def run_test_scan(mode_desc, anim_rate_ms=None, pause_anim=False):
    # Temporarily adjust scan_visualizer.py if needed
    vis_file = REPO_ROOT / "gui" / "pages" / "scan_visualizer.py"
    original_code = vis_file.read_text(encoding="utf-8")
    
    try:
        modified_code = original_code
        if pause_anim:
            modified_code = modified_code.replace("self.after(66, self._animate)", "pass")
            modified_code = modified_code.replace("self.after(33, self._animate)", "pass")
        elif anim_rate_ms:
            modified_code = modified_code.replace("self.after(66, self._animate)", f"self.after({anim_rate_ms}, self._animate)")
            modified_code = modified_code.replace("self.after(33, self._animate)", f"self.after({anim_rate_ms}, self._animate)")
        
        vis_file.write_text(modified_code, encoding="utf-8")
        
        env = os.environ.copy()
        env["SENTINELML_DEBUG"] = "1"
        env["SENTINELML_DEBUG_AUTOSCANS"] = "1"
        
        stats_file = Path(os.environ["LOCALAPPDATA"]) / "SentinelML" / "scan_debug_stats.jsonl"
        lines_before = len(stats_file.read_text(encoding="utf-8").strip().splitlines()) if stats_file.exists() else 0
        
        print(f"Running scan for {mode_desc}...")
        t0 = time.perf_counter()
        res = subprocess.run(["python", "app.py"], env=env, capture_output=True, text=True, timeout=120)
        dur = time.perf_counter() - t0
        
        lines_after = stats_file.read_text(encoding="utf-8").strip().splitlines()
        latest = json.loads(lines_after[-1])
        hb = latest.get("heartbeat", {})
        print(f"  {mode_desc} (dur={dur:.1f}s): Mean={hb.get('mean_ms',0):.1f}ms, p95={hb.get('p95_ms',0):.1f}ms, Max={hb.get('max_ms',0):.1f}ms")
        return hb
    finally:
        vis_file.write_text(original_code, encoding="utf-8")

def main():
    print("=" * 70)
    print("G4: VISUALIZER ANIMATION IMPACT ON HEARTBEAT GAPS")
    print("=" * 70)
    hb_paused = run_test_scan("Animation PAUSED", pause_anim=True)
    hb_30fps = run_test_scan("Animation at ~30 FPS (33ms)", anim_rate_ms=33)
    hb_15fps = run_test_scan("Animation capped at ~15 FPS (66ms)", anim_rate_ms=66)
    
    print("\nSUMMARY TABLE:")
    print(f"{'Condition':35s} | {'Mean Tick':10s} | {'p95 Tick':10s} | {'Max Tick':10s}")
    print("-" * 75)
    for name, hb in [("Visualizer PAUSED", hb_paused), 
                     ("Visualizer at 30 FPS", hb_30fps), 
                     ("Visualizer capped at 15 FPS", hb_15fps)]:
        print(f"{name:35s} | {hb.get('mean_ms',0):8.1f} ms | {hb.get('p95_ms',0):8.1f} ms | {hb.get('max_ms',0):8.1f} ms")

if __name__ == "__main__":
    main()
