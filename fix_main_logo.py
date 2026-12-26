with open('gui/main_window.py', 'r', encoding='utf-8') as f:
    content = f.read()

# Replace the logo
old_logo = """        ctk.CTkLabel(
            brand,
            text="\\U0001f6e1",
            font=ctk.CTkFont(size=36),
            text_color=C["accent"],
        ).pack(side="left")"""
new_logo = """        ctk.CTkLabel(
            brand,
            text=" S ",
            font=ctk.CTkFont(size=26, weight="bold"),
            text_color=C["bg"],
            fg_color=C["accent"],
            corner_radius=8
        ).pack(side="left")"""
content = content.replace(old_logo, new_logo)

# Replace the nav buttons
content = content.replace('text=f"  {icon}   {label}"', 'text=f"  {label}"')

# Clean up any leftover unicode
content = content.replace('\\u25cf ', '')
content = content.replace('\\u2714 ', '')
content = content.replace('\\u26a0 ', '')
content = content.replace('\\u2715 ', '')
content = content.replace('\\u25b6 ', '')
content = content.replace('\\u2192 ', '')
content = content.replace('\\U0001f6e1 ', '')
content = content.replace('\\U0001f6a8 ', '')

with open('gui/main_window.py', 'w', encoding='utf-8') as f:
    f.write(content)
print("Updated main_window.py with font-safe logo and text.")
