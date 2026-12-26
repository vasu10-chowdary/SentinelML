import sys, os, json
sys.path.insert(0, ".")

# Check what methods SentinelAI has
from ai.sentinel_ai import SentinelAI
print("SentinelAI methods:", [m for m in dir(SentinelAI) if not m.startswith("__")])
