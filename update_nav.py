with open("gui/main_window.py", "r", encoding="utf-8") as f:
    content = f.read()

# Replace import
content = content.replace("from gui.pages.architecture import ArchitecturePage", "from gui.pages.ransomware import RansomwarePage")

# Replace in page_classes
content = content.replace('"architecture":  ArchitecturePage,', '"ransomware":    RansomwarePage,')

# Replace in nav_items
content = content.replace('("architecture",  "Architecture", "[ ~ ]"),', '("ransomware",    "Ransomware",   "[ ? ]"),')

with open("gui/main_window.py", "w", encoding="utf-8") as f:
    f.write(content)
print("MainWindow navigation updated to Ransomware")
