with open('SentinelML_Production.spec', 'r', encoding='utf-8') as f:
    content = f.read()

old_code = "datas=[],\n    hiddenimports="
new_code = "datas=[('sentinel_icon.ico', '.')],\n    hiddenimports="

if old_code in content:
    content = content.replace(old_code, new_code)
    with open('SentinelML_Production.spec', 'w', encoding='utf-8') as f:
        f.write(content)
    print("Added sentinel_icon.ico to PyInstaller datas")
else:
    print("Could not find insertion point.")
