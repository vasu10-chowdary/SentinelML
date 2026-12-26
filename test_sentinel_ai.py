import sys
import time
from ai.provider import GeminiProvider
import config as cfg

config = cfg.load()
ai_cfg = config.get("ai", {})
api_key = ai_cfg.get("gemini_api_key", "")

provider = GeminiProvider(api_key=api_key)

print("REQUEST STARTED")
print(f"PROVIDER: {provider.get_name()}")
print(f"MODEL: {provider.MODEL}")

start = time.time()
success, response = provider.generate("Hello SentinelAI. Reply with exactly: AI_TEST_OK")
elapsed = time.time() - start

print(f"HTTP/SUCCESS: {success}")
print(f"RAW/PARSED RESPONSE: {response}")
print(f"REQUEST TIME: {elapsed:.3f}s")
