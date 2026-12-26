import codecs

with open("gui/pages/dashboard.py", "r", encoding="utf-8") as f:
    lines = f.readlines()

new_lines = []
for line in lines:
    if "from gui.pages.scan_visualizer import ScanVisualizer" in line:
        continue
    new_lines.append(line)

new_lines.insert(3, "from gui.pages.scan_visualizer import ScanVisualizer\n")

with open("gui/pages/dashboard.py", "w", encoding="utf-8") as f:
    f.writelines(new_lines)
