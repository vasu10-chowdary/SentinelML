import os
import re

bad_patterns = ["â", "ð", ">>> ", "[SHIELD]"]
findings = []

for root, _, files in os.walk("."):
    if ".git" in root or "__pycache__" in root or "build" in root or "dist" in root or "build_env" in root:
        continue
    for file in files:
        if file.endswith(".py") or file.endswith(".json") or file.endswith(".md"):
            path = os.path.join(root, file)
            try:
                with open(path, "r", encoding="utf-8") as f:
                    content = f.read()
                    for p in bad_patterns:
                        if p in content:
                            findings.append(f"{path}: Found {p}")
            except UnicodeDecodeError:
                # Try latin-1 just to check for mojibake
                try:
                    with open(path, "r", encoding="latin-1") as f:
                        content = f.read()
                        for p in bad_patterns:
                            if p in content:
                                findings.append(f"{path} (latin-1): Found {p}")
                except Exception:
                    pass

for f in findings:
    print(f)
