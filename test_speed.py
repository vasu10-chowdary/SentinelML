import time
import requests
import sys
from unittest.mock import patch
import config as cfg
from ai.provider import GeminiProvider

config = cfg.load()
api_key = config.get("ai", {}).get("gemini_api_key", "")
provider = GeminiProvider(api_key=api_key)

prompts = [
    "Hello SentinelAI. Reply with exactly: AI_TEST_OK",
    "What is ransomware?"
]

print("=== DIRECT API SPEED TEST ===", flush=True)
for p in prompts:
    print(f"\nPrompt: {p}", flush=True)
    times = []
    for i in range(3):
        start = time.time()
        success, response = provider.generate(p)
        elapsed = time.time() - start
        times.append(elapsed)
        print(f"Run {i+1}: {elapsed:.3f}s | Success: {success}", flush=True)
        time.sleep(2)
    avg = sum(times)/len(times)
    print(f"Average: {avg:.3f}s", flush=True)
