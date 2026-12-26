with open("gui/pages/sentinel_ai_page.py", "r", encoding="utf-8", errors="ignore") as f:
    lines = f.readlines()
# Show the full _process function to understand how each prompt is handled
in_process = False
for i, line in enumerate(lines):
    if "def _process" in line:
        in_process = True
    if in_process:
        print(f"{i}: {line.rstrip().encode('ascii', 'ignore').decode('ascii')}")
    if in_process and i > 204 and line.strip() == "":
        pass
    if in_process and "def " in line and i > 204:
        break
