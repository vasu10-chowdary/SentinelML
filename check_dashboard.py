import sys
import codecs
sys.stdout = codecs.getwriter("utf-8")(sys.stdout.detach())

with open("gui/pages/dashboard.py", "r", encoding="utf-8") as f:
    lines = f.readlines()
for i, line in enumerate(lines):
    if "def _on_scan" in line:
        for j in range(i, i+15):
            print(lines[j], end="")
        break
