with open('gui/main_window.py', 'r', encoding='utf-8') as f:
    content = f.read()

old_code = """        # Maximise on first open\n\n        try:\n\n            self.state("zoomed")"""

new_code = """        # Set application icon\n        try:\n            import sys\n            from pathlib import Path\n            icon_path = Path(__file__).parent.parent / "sentinel_icon.ico"\n            if getattr(sys, "frozen", False):\n                icon_path = Path(sys._MEIPASS) / "sentinel_icon.ico"\n            if icon_path.exists():\n                self.iconbitmap(str(icon_path))\n        except Exception as e:\n            pass\n\n        # Maximise on first open\n\n        try:\n\n            self.state("zoomed")"""

if old_code in content:
    content = content.replace(old_code, new_code)
    with open('gui/main_window.py', 'w', encoding='utf-8') as f:
        f.write(content)
    print("Injected icon setup into main_window.py")
else:
    print("Could not find insertion point. Trying alternative method...")
