import sys, os, json, time
import logging
sys.path.insert(0, ".")

logging.basicConfig(level=logging.INFO)

localappdata = os.environ.get("LOCALAPPDATA")
config_path = os.path.join(localappdata, "SentinelML", ".sentinelml_v2.json")
with open(config_path, "r", encoding="utf-8") as f:
    cfg = json.load(f)

ai_cfg = cfg.get("ai", {})
from ai.sentinel_ai import SentinelAI

copilot = SentinelAI(ai_cfg)
print("Initializing SentinelAI...")
copilot.initialize()
print(f"Status: {copilot.status}")

if copilot.status == "READY":
    print(f"Provider identified as: {copilot.provider.get_name()}")
    print("Testing 'What is ransomware?'")
    result = copilot.ask("What is ransomware?")
    print(f"Response: {result[:400]}")
    
    print("\nTesting 'Explain my latest scan' with no scan")
    result2 = copilot.ask("Explain my latest scan", scan_result=None)
    print(f"Response: {result2[:400]}")
else:
    print("Failed to initialize!")
