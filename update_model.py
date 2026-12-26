with open("ai/provider.py", "r", encoding="utf-8") as f:
    content = f.read()

content = content.replace('MODEL = "gemini-flash-latest"', 'MODEL = "gemini-3.6-flash"')

with open("ai/provider.py", "w", encoding="utf-8") as f:
    f.write(content)

print("Updated model in ai/provider.py")
