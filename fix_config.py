import os

with open('config.py', 'r', encoding='utf-8') as f:
    content = f.read()

new_defaults = """    "theme": "dark",
    "appearance_mode": "dark",
    "color_theme": "blue",
    "ai": {
        "enabled": False,
        "backend": "auto",
        "gemini_api_key": ""
    }
}"""
content = content.replace("""    "theme": "dark",
    "appearance_mode": "dark",
    "color_theme": "blue",
}""", new_defaults)

with open('config.py', 'w', encoding='utf-8') as f:
    f.write(content)
