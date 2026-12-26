import sys, os, json, traceback, time
sys.path.insert(0, ".")

localappdata = os.environ.get("LOCALAPPDATA")
config_path = os.path.join(localappdata, "SentinelML", ".sentinelml_v2.json")
with open(config_path, "r", encoding="utf-8") as f:
    cfg = json.load(f)

ai_cfg = cfg.get("ai", {})
from ai.sentinel_ai import SentinelAI

print("=== TEST 2 --- SentinelAI without scan (AI_TEST_OK) ===")
copilot = SentinelAI(ai_cfg)
copilot.initialize()
print(f"Status after init: {copilot.status} / {copilot.status_detail}")
print()

if copilot.status != "READY":
    print(f"FAIL: SentinelAI not READY: {copilot.status}")
else:
    # Test 2
    t0 = time.time()
    result = copilot.ask("Hello SentinelAI. Reply with exactly: AI_TEST_OK", scan_result=None)
    elapsed = time.time() - t0
    print(f"Response ({elapsed:.1f}s):\n{result[:400]}")
    print()

    # Test 3
    print("=== TEST 3 --- Normal question: What is ransomware? ===")
    t0 = time.time()
    result2 = copilot.ask("What is ransomware? Answer in 2 sentences.", scan_result=None)
    elapsed2 = time.time() - t0
    print(f"Response ({elapsed2:.1f}s):\n{result2[:400]}")
    print()

    # Test 4
    print("=== TEST 4 --- explain_scan(None) - no scan ===")
    result3 = copilot.explain_scan(None)
    print(f"Response:\n{result3[:300]}")
    print()

    print("TESTS 2-4 COMPLETE")
