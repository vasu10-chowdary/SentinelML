with open("gui/pages/scan_visualizer.py", "r", encoding="utf-8") as f:
    content = f.read()

content = content.replace("from constants import COLORS as C", "from constants import COLOURS as C")

with open("gui/pages/scan_visualizer.py", "w", encoding="utf-8") as f:
    f.write(content)
