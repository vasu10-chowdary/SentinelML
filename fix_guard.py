with open('guard/sentinel_guard.py', 'r', encoding='utf-8') as f:
    lines = f.readlines()

# find line 129 and remove it
new_lines = []
for i, line in enumerate(lines):
    if i == 128 and line.strip() == 'try:':
        continue
    new_lines.append(line)

with open('guard/sentinel_guard.py', 'w', encoding='utf-8') as f:
    f.writelines(new_lines)

print("Fixed sentinel_guard.py")
