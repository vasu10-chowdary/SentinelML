with open("gui/pages/ransomware.py", "r", encoding="utf-8") as f:
    c = f.read()

c = c.replace("from constants import C", "from constants import COLOURS as C")

with open("gui/pages/ransomware.py", "w", encoding="utf-8") as f:
    f.write(c)
print("Import fixed.")
