import codecs

with open("gui/pages/scan_visualizer.py", "r", encoding="utf-8") as f:
    content = f.read()

# Remove borders to look cleaner and more premium
content = content.replace('border_width=1, border_color=C["border"]', 'border_width=0')
content = content.replace('border_width=1, border_color=C["accent"]', 'border_width=0')
# Let's keep the canvas frame border maybe? Or make it border_width=0 too.
content = content.replace('border_width=2', 'border_width=1, border_color=C["border"]')

with open("gui/pages/scan_visualizer.py", "w", encoding="utf-8") as f:
    f.write(content)

print("cleaned up UI borders")
