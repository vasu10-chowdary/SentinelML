print("--- gui/startup_animation.py ---")
with open("gui/startup_animation.py", "r", encoding="utf-8") as f:
    lines = f.readlines()
    for i in range(90, 105):
        if i < len(lines):
            print(lines[i].rstrip())
print("\n--- utils/platform_utils.py ---")
with open("utils/platform_utils.py", "r", encoding="utf-8") as f:
    lines = f.readlines()
    for i in range(40, 55):
        if i < len(lines):
            print(lines[i].rstrip())
