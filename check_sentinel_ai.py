with open("ai/sentinel_ai.py", "r", encoding="utf-8", errors="ignore") as f:
    lines = f.readlines()
for i in range(85, 185):
    if i < len(lines):
        print(f"{i}: {lines[i].rstrip().encode('ascii', 'ignore').decode('ascii')}")
