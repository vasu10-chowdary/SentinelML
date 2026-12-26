import os

with open('gui/pages/dashboard.py', 'r', encoding='utf-8') as f:
    content = f.read()

# Replace any existing corrupted characters or bad placeholders
replacements = {
    '>>> Fast Live Scan': '\\u25b6 Fast Live Scan',
    '[SHIELD] Guard: Inactive': '\\u26a0 Guard: Inactive',
    '[OK] Guard: Active': '\\u2714 Guard: Active',
    '●': '\\u25cf',
    '[WARN] Analysis failed:': '\\u26a0 Analysis failed:',
    '[FAIL] CRITICAL:': '\\u2715 CRITICAL:',
    '[WARN] RANSOMWARE DETECTED': '\\u26a0 RANSOMWARE DETECTED',
}

for k, v in replacements.items():
    content = content.replace(k, v)

with open('gui/pages/dashboard.py', 'w', encoding='utf-8') as f:
    f.write(content)
print("dashboard.py basic text cleaned")
