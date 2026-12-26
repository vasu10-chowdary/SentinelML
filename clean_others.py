import os

files_to_check = [
    'gui/pages/architecture.py',
    'gui/pages/settings.py',
    'gui/pages/threats.py',
    'gui/startup_animation.py',
]

for filepath in files_to_check:
    with open(filepath, 'r', encoding='utf-8') as f:
        content = f.read()
    
    # Replace any leftover bracket placeholders
    content = content.replace('[SHIELD]', '\\U0001f6e1')
    content = content.replace('[OK]', '\\u2714')
    content = content.replace('[WARN]', '\\u26a0')
    content = content.replace('[FAIL]', '\\u2715')
    content = content.replace('[X]', '\\u2715')
    content = content.replace('[DEMO]', '')
    content = content.replace('>>>', '\\u2192')
    
    with open(filepath, 'w', encoding='utf-8') as f:
        f.write(content)
    print(f"Cleaned placeholders in {filepath}")
