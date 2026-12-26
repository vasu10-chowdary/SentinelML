import os
findings = []
for root, _, files in os.walk("."):
    if ".git" in root or "__pycache__" in root or "venv" in root or "build_env" in root or "build" in root or "dist" in root:
        continue
    for file in files:
        if file.endswith(".py"):
            path = os.path.join(root, file)
            with open(path, "r", encoding="utf-8") as f:
                lines = f.readlines()
                for i, line in enumerate(lines):
                    if line.strip() == "except:" or line.strip().startswith("except:"):
                        findings.append(f"{path}:{i+1} {line.strip()}")
for f in findings: print(f)
