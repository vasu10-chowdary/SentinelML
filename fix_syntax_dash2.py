with open("gui/pages/dashboard.py", "r", encoding="utf-8") as f:
    lines = f.readlines()

new_lines = []
skip = False
for line in lines:
    if "flow_text =" in line:
        skip = True
        new_lines.append('        flow_text = "[ RAW TELEMETRY ]\\n       |\\n       v\\n[ FEATURE EXTRACT (19) ]\\n       |\\n       v\\n[ STANDARD SCALER ]\\n       |\\n       v\\n[ RANDOM FOREST ]"\n')
        continue
    if skip:
        if '")' in line or "]" in line and '"' in line and not "ctk.CTkLabel" in line:
            if "RANDOM FOREST" in line or '")' in line:
                skip = False
        continue
    new_lines.append(line)

with open("gui/pages/dashboard.py", "w", encoding="utf-8") as f:
    f.writelines(new_lines)

print("Cleaned up flow_text.")
