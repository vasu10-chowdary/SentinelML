import sys
sys.path.insert(0, ".")
import inspect
from ai.sentinel_ai import SentinelAI
print(inspect.getsource(SentinelAI.initialize))
