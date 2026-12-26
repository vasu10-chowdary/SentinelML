import traceback
import requests
import json
import os
from pathlib import Path

localappdata = os.environ.get("LOCALAPPDATA")
exe_config_path = Path(localappdata) / "SentinelML" / ".sentinelml_v2.json"
with open(exe_config_path, "r") as f:
    exe_config = json.load(f)
ai_cfg = exe_config.get("ai", {})

try:
    from ai.sentinel_ai import SentinelAI
    copilot = SentinelAI(ai_cfg)
    copilot.initialize()
    print("AI status:", copilot.status)
    reply = copilot.ask("Hello SentinelAI. Reply with exactly: AI_TEST_OK", None)
    print("Reply:", reply)
except Exception as e:
    print("Caught exception:")
    traceback.print_exc()
