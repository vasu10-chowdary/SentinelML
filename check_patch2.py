with open("gui/main_window.py", "r", encoding="utf-8") as f:
    for i, line in enumerate(f.readlines()):
        if "show_page(" in line:
            print(f"{i}: {line.rstrip()}")
