import requests
import config as cfg

api_key = cfg.load().get("ai", {}).get("gemini_api_key", "")
r = requests.get(f"https://generativelanguage.googleapis.com/v1beta/models?key={api_key}")
if r.status_code == 200:
    for m in r.json().get("models", []):
        print(m["name"])
else:
    print("Error:", r.status_code, r.text)
