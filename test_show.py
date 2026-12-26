with open("gui/main_window.py", "r", encoding="utf-8") as f:
    in_build = False
    for line in f.readlines():
        if "def _show_page" in line:
            in_build = True
        if in_build:
            print(line.rstrip())
        if in_build and "def " in line and "def _show_page" not in line:
            break
