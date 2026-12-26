with open("gui/main_window.py", "r", encoding="utf-8", errors="ignore") as f:
    lines = f.readlines()[:40]
    for i, line in enumerate(lines):
        print(f"{i}: {line.strip().encode('ascii', 'ignore').decode('ascii')}")
