with open("gui/pages/dashboard.py", "r", encoding="utf-8") as f:
    lines = f.readlines()
    for i in range(415, 435):
        print(f"{i+1}: {repr(lines[i])}".encode('ascii', 'ignore').decode())
