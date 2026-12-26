import sys
import codecs
sys.stdout = codecs.getwriter("utf-8")(sys.stdout.detach())

with open("gui/pages/dashboard.py", "r", encoding="utf-8", errors="ignore") as f:
    for i, line in enumerate(f):
        if "def " in line or "scan" in line.lower():
            print(f"{i}: {line.strip()}")
