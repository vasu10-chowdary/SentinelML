with open("app.py", "r", encoding="utf-8") as f:
    content = f.read()

content = content.replace("duration=2500", "duration=4200")

with open("app.py", "w", encoding="utf-8") as f:
    f.write(content)
print("app.py duration updated to 4200ms")
