import time
import requests
import config as cfg

config = cfg.load()
api_key = config.get("ai", {}).get("gemini_api_key", "")
url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-3.6-flash:generateContent?key={api_key}"
payload = {"contents": [{"parts": [{"text": "Reply only with: AI_TEST_OK"}]}]}

print("Sending request with timeout=180...")
start = time.time()
try:
    r = requests.post(url, json=payload, headers={"Content-Type": "application/json"}, timeout=180)
    print(f"Status: {r.status_code}")
except Exception as e:
    print(f"Error: {e}")
print(f"Elapsed: {time.time()-start:.3f}s")
