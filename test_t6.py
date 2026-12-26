import sys
sys.path.insert(0, ".")

print("=== TEST 6 --- Network Timeout Code Review ===")

# Read the timeout implementation in sentinel_ai_page.py
with open("gui/pages/sentinel_ai_page.py", "r", encoding="utf-8", errors="ignore") as f:
    content = f.read()

lines = content.split("\n")
in_timeout = False
for i, line in enumerate(lines):
    if "_timeout_monitor" in line or "15" in line and "sleep" in line or "stale" in line.lower():
        print(f"{i}: {line.encode('ascii', 'ignore').decode('ascii')}")

print()
print("=== TEST 6b --- Stale request protection review ===")
for i, line in enumerate(lines):
    if "current_req" in line or "stale" in line.lower() or "_request_id" in line:
        print(f"{i}: {line.encode('ascii', 'ignore').decode('ascii')}")
