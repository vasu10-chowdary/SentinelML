import sys, os, json, requests
localappdata = os.environ.get("LOCALAPPDATA")
config_path = os.path.join(localappdata, "SentinelML", ".sentinelml_v2.json")
with open(config_path, "r", encoding="utf-8") as f:
    cfg = json.load(f)

key = cfg.get("ai", {}).get("gemini_api_key", "")
if not key:
    print("NO KEY")
    sys.exit(1)

url = f"https://generativelanguage.googleapis.com/v1beta/models?key={key}"
r = requests.get(url)
if r.status_code == 200:
    models = r.json().get("models", [])
    print("Available Gemini Models:")
    for m in models:
        print("  - " + m.get("name").replace("models/", ""))
else:
    print(f"Error {r.status_code}: {r.text}")
