import sys, os, json, traceback, time
sys.path.insert(0, ".")

localappdata = os.environ.get("LOCALAPPDATA")
config_path = os.path.join(localappdata, "SentinelML", ".sentinelml_v2.json")
with open(config_path, "r", encoding="utf-8") as f:
    cfg = json.load(f)

ai_cfg = cfg.get("ai", {})

print("=== TEST 2 — SentinelAI without scan (AI_TEST_OK) ===")
try:
    from ai.sentinel_ai import SentinelAI

    copilot = SentinelAI(ai_cfg)
    ok, resp = copilot.is_available()
    print(f"is_available: {ok}, provider: {resp}")

    # Simulate what _process() does with scan_res=None (fix applied)
    scan_res = None  # no scan yet
    prompt = "Hello SentinelAI. Reply with exactly: AI_TEST_OK"

    t0 = time.time()
    result = copilot.ask(prompt, None)
    elapsed = time.time() - t0
    print(f"Response ({elapsed:.1f}s): {result[:200]}")
except Exception as e:
    traceback.print_exc()

print()
print("=== TEST 3 — Normal question ===")
try:
    prompt2 = "What is ransomware?"
    t0 = time.time()
    result2 = copilot.ask(prompt2, None)
    elapsed2 = time.time() - t0
    print(f"Response ({elapsed2:.1f}s): {result2[:300]}")
except Exception as e:
    traceback.print_exc()

print()
print("=== TEST 4 — Latest scan with no scan ===")
try:
    # scan_res is None — SentinelAI should say no scan available
    result3 = copilot.explain_scan(None)
    print(f"Response: {result3[:300]}")
except Exception as e:
    traceback.print_exc()
