with open("gui/pages/sentinel_ai_page.py", "r", encoding="utf-8", errors="ignore") as f:
    lines = f.readlines()

# Remove ALL auto-trigger lines
new_lines = [l for l in lines if "AI_TEST_OK" not in l]

with open("gui/pages/sentinel_ai_page.py", "w", encoding="utf-8") as f:
    f.writelines(new_lines)

print(f"Removed {len(lines) - len(new_lines)} auto-trigger lines")
