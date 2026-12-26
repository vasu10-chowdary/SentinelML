import os

with open('gui/main_window.py', 'r', encoding='utf-8') as f:
    content = f.read()

# Replace any existing corrupted characters or bad placeholders

# Branding
content = content.replace('text=">>>"', 'text="\\U0001f6e1"') # Shield
content = content.replace('text=">>> SentinelML"', 'text="\\U0001f6e1 SentinelML"')
content = content.replace('text="[SHIELD]"', 'text="\\U0001f6e1"')

# Nav buttons
content = content.replace('text="- Dashboard"', 'text="\\u25a0 Dashboard"')
content = content.replace('text="[SHIELD]ï¸ Threat Log"', 'text="\\u2630 Threat Log"')
content = content.replace('text="---ï¸ Architecture"', 'text="\\u25a6 Architecture"')
content = content.replace('text="-š™ï¸ Settings"', 'text="\\u2699 Settings"')

# Fallbacks from previous script
content = content.replace('text="[HOME] Dashboard"', 'text="\\u25a0 Dashboard"')
content = content.replace('text="[SHIELD] Threat Log"', 'text="\\u2630 Threat Log"')
content = content.replace('text="[BUILD] Architecture"', 'text="\\u25a6 Architecture"')
content = content.replace('text="[GEAR] Settings"', 'text="\\u2699 Settings"')

content = content.replace('"[OK] SYSTEM SAFE"', '"\\u2714 SYSTEM SAFE"')
content = content.replace('"[WARN] SYSTEM WARNING"', '"\\u26a0 SYSTEM WARNING"')
content = content.replace('"[FAIL] SCAN ERROR"', '"\\u2715 SCAN ERROR"')
content = content.replace('self._status_dot.configure(text=f"{status}"', 'self._status_dot.configure(text=f"\\u25cf {status}"')

# Some bad emojis that were in the original code
content = content.replace('---', '')
content = content.replace('-š', '')

with open('gui/main_window.py', 'w', encoding='utf-8') as f:
    f.write(content)
print("main_window.py cleaned")
