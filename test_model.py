import sys
import time
from ai.provider import GeminiProvider
import config as cfg

config = cfg.load()
api_key = config.get("ai", {}).get("gemini_api_key", "")

provider = GeminiProvider(api_key=api_key)

print(f"Testing {provider.MODEL}...")
start = time.time()
success, response = provider.generate("Reply only with: AI_TEST_OK")
elapsed = time.time() - start

print(f"HTTP/SUCCESS: {success}")
print(f"RAW/PARSED RESPONSE: {response}")
print(f"REQUEST TIME: {elapsed:.3f}s")
