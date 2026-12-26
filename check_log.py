with open("utils/logging_config.py", "r", encoding="utf-8") as f:
    content = f.read()
    if "sys.stderr" in content or "traceback" in content:
        print("Stderr redirected or traceback found.")
    else:
        print("No stderr redirection found.")
