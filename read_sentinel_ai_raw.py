with open("ai/sentinel_ai.py", "r", encoding="utf-8", errors="ignore") as f:
    lines = f.readlines()
for i, line in enumerate(lines):
    print(f"{i}: {repr(line.rstrip())}")
