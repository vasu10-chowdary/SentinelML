with open('gui/main_window.py', 'r', encoding='utf-8') as f:
    content = f.read()

old_code = """        # Maximise on first open
        try:
            self.state("zoomed")
        except Exception:
            self.geometry("1280x800")"""

new_code = """        # Set application icon if available
        import os
        from utils.paths import get_application_root
        icon_path = get_application_root() / "sentinel_icon.ico"
        if icon_path.exists():
            try:
                self.iconbitmap(str(icon_path))
            except Exception as e:
                log.warning("Could not set window icon: %s", e)

        # Maximise on first open
        try:
            self.state("zoomed")
        except Exception:
            self.geometry("1280x800")"""

if old_code in content:
    content = content.replace(old_code, new_code)
    with open('gui/main_window.py', 'w', encoding='utf-8') as f:
        f.write(content)
    print("Injected icon setup into main_window.py")
else:
    print("Could not find insertion point")
