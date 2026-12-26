import sys
import time
from ai.provider import GeminiProvider
import config as cfg

config = cfg.load()
api_key = config.get("ai", {}).get("gemini_api_key", "")

provider = GeminiProvider(api_key=api_key)
provider.MODEL = "gemini-3.5-flash"
provider.url = f"{provider.base}/{provider.MODEL}:generateContent?key={api_key}"

start = time.time()
success, response = provider.generate("Reply only with: AI_TEST_OK")
elapsed = time.time() - start

print(f"gemini-3.5-flash -> {success}: {response} ({elapsed:.2f}s)")
