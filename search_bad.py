import os
import re

bad_patterns = [">>>", "[SHIELD]", "[DEMO]", "-", "-"]
found = False
for root, dirs, files in os.walk('.'):
    # filter out unwanted dirs
    dirs[:] = [d for d in dirs if d not in ('venv', 'build_env', 'build', 'dist', '.git', '__pycache__')]
    for file in files:
        if file.endswith('.py') or file.endswith('.json') or file.endswith('.md'):
            path = os.path.join(root, file)
            try:
                with open(path, 'r', encoding='utf-8') as f:
                    for i, line in enumerate(f):
                        for bp in bad_patterns:
                            if bp in line:
                                print(f"{path}:{i+1}: {line.strip()}")
                                found = True
            except:
                pass
if not found:
    print("Clean!")
