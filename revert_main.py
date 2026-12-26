with open("gui/main_window.py", "r", encoding="utf-8", errors="ignore") as f:
    lines = f.readlines()

# Find the diagnostic auto-switch line and remove it
new_lines = []
for line in lines:
    if 'self.after(1000, lambda: self._show_page("sentinel_ai"))' in line:
        continue  # Remove diagnostic line
    new_lines.append(line)

with open("gui/main_window.py", "w", encoding="utf-8") as f:
    f.writelines(new_lines)

print("Removed auto-switch from main_window.py")
