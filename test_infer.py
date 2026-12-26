import sys, os, json, requests
localappdata = os.environ.get("LOCALAPPDATA")
config_path = os.path.join(localappdata, "SentinelML", ".sentinelml_v2.json")
with open(config_path, "r", encoding="utf-8") as f:
    cfg = json.load(f)

key = cfg.get("ai", {}).get("gemini_api_key", "")
if not key: sys.exit(1)

model = "gemini-3.6-flash"
url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={key}"

payload = {"contents": [{"parts": [{"text": "Reply only with: OK"}]}]}
print(f"Testing {model}...")
r = requests.post(url, headers={"Content-Type": "application/json"}, json=payload)
print(f"Status Code: {r.status_code}")
if r.status_code != 200:
    print(r.text)

print("\nTesting gemini-3.5-flash fallback...")
model2 = "gemini-3.5-flash"
url2 = f"https://generativelanguage.googleapis.com/v1beta/models/{model2}:generateContent?key={key}"
r2 = requests.post(url2, headers={"Content-Type": "application/json"}, json=payload)
print(f"Status Code: {r2.status_code}")
if r2.status_code == 200:
    print(r2.json()["candidates"][0]["content"]["parts"][0]["text"])
