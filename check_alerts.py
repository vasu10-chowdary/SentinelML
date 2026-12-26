with open("scanner/scan_engine.py", "r", encoding="utf-8") as f:
    c = f.read()
    import re
    matches = re.findall(r'alert_manager\.add_alert\([^)]+\)', c)
    for m in matches:
        print(m)
