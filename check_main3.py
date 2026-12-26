with open("gui/main_window.py", "r", encoding="utf-8", errors="ignore") as f:
    for i, line in enumerate(f.readlines()):
        if "show_page" in line:
            print(f"{i}: {line.rstrip().encode('ascii', 'ignore').decode('ascii')}")
