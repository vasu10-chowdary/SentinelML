import sys, io
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8")
with open("constants.py", "r", encoding="utf-8") as f:
    print(f.read())
