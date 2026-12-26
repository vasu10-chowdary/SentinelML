import sys, json
sys.path.insert(0, '.')
from ai.sentinel_ai import SentinelAI

with open('.sentinelml_v2.json') as f:
    cfg = json.load(f)

print('=== SENTINELAI DIAGNOSIS TEST ===')
ai = SentinelAI(cfg.get('ai', {}))
ai.initialize()
print('Status:', ai.status)
print('Detail:', getattr(ai, 'status_detail', 'N/A'))
if ai.provider:
    print('Provider:', ai.provider.get_name())
print()

tests = [
    'Reply with exactly: SentinelAI is working.',
    'What does high entropy mean in cybersecurity? Keep under 30 words.',
    'Explain the difference between WARNING and THREAT DETECTED in under 30 words.',
]

for i, q in enumerate(tests, 1):
    print(f'TEST {i}: {q}')
    result = ai.ask(q)
    print(f'RESPONSE: {result[:200]}')
    print()
