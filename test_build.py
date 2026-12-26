with open("gui/main_window.py", "r", encoding="utf-8") as f:
    in_build = False
    for line in f.readlines():
        if "def _build_pages" in line:
            in_build = True
        if in_build:
            print(line.rstrip())
        if in_build and "def " in line and "def _build_pages" not in line:
            break
