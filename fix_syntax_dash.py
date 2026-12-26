with open("gui/pages/dashboard.py", "r", encoding="utf-8") as f:
    c = f.read()

import re
# Remove the bad flow_text definition entirely and replace it
bad_pattern = r'flow_text = \(\s*".*?\]"\s*\)'
replacement = """flow_text = "[ RAW TELEMETRY ]\\n       |\\n       v\\n[ FEATURE EXTRACT (19) ]\\n       |\\n       v\\n[ STANDARD SCALER ]\\n       |\\n       v\\n[ RANDOM FOREST ]" """

c = re.sub(r'flow_text = \(\s*.*?\[ RANDOM FOREST \]\n"\s*\)', replacement, c, flags=re.DOTALL)

with open("gui/pages/dashboard.py", "w", encoding="utf-8") as f:
    f.write(c)

print("Syntax fixed")
