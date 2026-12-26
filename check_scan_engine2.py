with open("scanner/scan_engine.py", "r", encoding="utf-8") as f:
    lines = f.readlines()
for i in range(165, 185):
    print(f"{i}: {lines[i].strip()}")
for i in range(435, 455):
    print(f"{i}: {lines[i].strip()}")
