with open("gui/pages/__init__.py", "r", encoding="utf-8") as f:
    c = f.read()

c = c.replace("ArchitecturePage", "RansomwarePage")
c = c.replace("architecture", "ransomware")

with open("gui/pages/__init__.py", "w", encoding="utf-8") as f:
    f.write(c)
print("Updated __init__.py")
