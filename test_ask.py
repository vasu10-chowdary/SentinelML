import sys, json, os, traceback
from pathlib import Path
sys.path.insert(0, '.')
from ai.sentinel_ai import SentinelAI

localappdata = os.environ.get('LOCALAPPDATA')
exe_config_path = Path(localappdata) / 'SentinelML' / '.sentinelml_v2.json'
with open(exe_config_path, 'r') as f:
    exe_config = json.load(f)

ai_cfg = exe_config.get('ai', {})

copilot = SentinelAI(ai_cfg)
copilot.initialize()

try:
    print("Calling ask...")
    reply = copilot.ask("Hello SentinelAI. Reply with exactly: AI_TEST_OK")
    print("Reply:", reply)
except Exception as e:
    print("Exception during ask:")
    traceback.print_exc()
