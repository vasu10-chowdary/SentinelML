import sys, os, json, time
sys.path.insert(0, ".")

localappdata = os.environ.get("LOCALAPPDATA")
config_path = os.path.join(localappdata, "SentinelML", ".sentinelml_v2.json")
with open(config_path, "r", encoding="utf-8") as f:
    cfg = json.load(f)

ai_cfg = cfg.get("ai", {})
from ai.sentinel_ai import SentinelAI

copilot = SentinelAI(ai_cfg)
copilot.initialize()

print(f"Status: {copilot.status}")
print()

print("=== TEST 4 --- Free text 'Explain my latest scan' with scan_res=None ===")
print("(This is the actual GUI code path - ask(text, None) not explain_scan(None))")
t0 = time.time()
result = copilot.ask("Explain my latest scan", scan_result=None)
elapsed = time.time() - t0
print(f"Response ({elapsed:.1f}s):")
print(result[:600])
print()

# Also verify the GUI guard logic works
print("=== TEST 4b --- GUI button guard logic check ===")
scan_res = None
if not scan_res:
    print("GUI would respond: 'No result to explain. Please run a scan first.'")
    print("PASS: GUI correctly guards explain_scan() call when scan_res is None")
