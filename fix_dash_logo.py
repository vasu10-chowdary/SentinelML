with open('gui/pages/dashboard.py', 'r', encoding='utf-8') as f:
    content = f.read()

content = content.replace('\\u26a0 ', '')
content = content.replace('\\u2714 ', '')
content = content.replace('\\u2715 ', '')
content = content.replace('\\u25b6 ', '')
content = content.replace('\\u2192 ', '')
content = content.replace('\\U0001f6e1 ', '')
content = content.replace('\\U0001f6a8 ', '')

with open('gui/pages/dashboard.py', 'w', encoding='utf-8') as f:
    f.write(content)
print("Updated dashboard.py to be 100% font-safe.")
