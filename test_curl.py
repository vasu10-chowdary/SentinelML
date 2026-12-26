import requests
import config as cfg

api_key = cfg.load().get("ai", {}).get("gemini_api_key", "")
url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-3.6-flash:generateContent?key={api_key}"
payload = {"contents": [{"parts": [{"text": "Reply only with: AI_TEST_OK"}]}]}

print("Sending request...")
try:
    r = requests.post(url, json=payload, headers={"Content-Type": "application/json"}, timeout=10)
    print("Status:", r.status_code)
    print("Response:", r.text[:200])
except Exception as e:
    print("Error:", str(e))
