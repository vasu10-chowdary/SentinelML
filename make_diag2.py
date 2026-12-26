import subprocess

# Minimal test: only test importing ai.provider and making a real request
diag2 = """
import sys, os, traceback

print("=== SENTINELAI DEPENDENCY TRACE ===")
print(f"Frozen: {getattr(sys, '_MEIPASS', 'NOT_FROZEN')}")
print()

print("-- Step 1: import typing_extensions --")
try:
    import typing_extensions
    print(f"OK: {typing_extensions.__version__}")
except Exception as e:
    print(f"FAIL: {e}")
print()

print("-- Step 2: import requests --")
try:
    import requests
    print(f"OK: {requests.__version__}")
except Exception as e:
    print(f"FAIL: {e}")
    traceback.print_exc()
print()

print("-- Step 3: import urllib3.util.retry (uses typing_extensions conditionally) --")
try:
    import urllib3.util.retry
    print("OK")
except Exception as e:
    print(f"FAIL: {e}")
    traceback.print_exc()
print()

print("-- Step 4: requests.post() actual call --")
try:
    import requests
    r = requests.post(
        "https://generativelanguage.googleapis.com/v1beta/models/gemini-3.6-flash:generateContent",
        timeout=10,
        json={"contents": [{"parts": [{"text": "reply: TEST_OK"}]}]}
    )
    print(f"HTTP {r.status_code}")
    print(r.text[:200])
except Exception as e:
    print(f"FAIL: {type(e).__name__}: {e}")
    traceback.print_exc()

print()
print("=== DONE ===")
"""
with open("diag2_test.py", "w", encoding="utf-8") as f:
    f.write(diag2)
print("Written diag2_test.py")
