with open("gui/main_window.py", "r", encoding="utf-8") as f:
    in_finish = False
    for line in f:
        if "def _finish_startup" in line:
            in_finish = True
        if in_finish:
            print(line.rstrip())
            if "def _show_page" in line:
                break
