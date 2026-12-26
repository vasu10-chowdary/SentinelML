import os, json

config_path = os.path.join(os.environ.get("LOCALAPPDATA"), "SentinelML", ".sentinelml_v2.json")
with open(config_path, "r", encoding="utf-8") as f:
    cfg = json.load(f)

ai_cfg = cfg.get("ai", {})
key = ai_cfg.get("gemini_api_key", "NOT FOUND")
model = ai_cfg.get("model", "NOT FOUND")
# Redact: show only last 4 chars of key
key_redacted = "****" + key[-4:] if len(key) > 4 else "TOO SHORT"
print(f"Model: {model}")
print(f"Key ends with: {key_redacted}")
print(f"Key present: {bool(key and key != 'NOT FOUND')}")
