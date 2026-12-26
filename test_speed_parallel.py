import time
import requests
import sys
import config as cfg
from ai.provider import GeminiProvider

prompt = sys.argv[1]
run_id = sys.argv[2]

config = cfg.load()
api_key = config.get("ai", {}).get("gemini_api_key", "")
provider = GeminiProvider(api_key=api_key)

start = time.time()
success, response = provider.generate(prompt)
elapsed = time.time() - start

with open(f"speed_results_{run_id}.txt", "w", encoding="utf-8") as f:
    f.write(f"{elapsed:.3f}")
