import os
import re

bad_patterns = ["-", "-"]
found = False
for root, dirs, files in os.walk('.'):
    # filter out unwanted dirs
    dirs[:] = [d for d in dirs if d not in ('venv', 'build_env', 'build', 'dist', '.git', '__pycache__')]
    for file in files:
        if file.endswith('.py') or file.endswith('.json') or file.endswith('.md'):
            path = os.path.join(root, file)
            try:
                with open(path, 'r', encoding='utf-8') as f:
                    content = f.read()
                    changed = False
                    for bp in bad_patterns:
                        if bp in content:
                            content = content.replace(bp, "-")
                            changed = True
                    if changed:
                        with open(path, 'w', encoding='utf-8') as fw:
                            fw.write(content)
                        print(f"Sanitized {path}")
            except:
                pass
