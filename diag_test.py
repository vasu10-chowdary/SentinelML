import sys
import os
import traceback

print("=== SENTINELML EXE DIAGNOSTIC ===")
print(f"Python: {sys.version}")
print(f"Frozen: {getattr(sys, 'frozen', False)}")
print(f"sys._MEIPASS: {getattr(sys, '_MEIPASS', 'NOT FROZEN')}")
print()

tests = [
    'requests',
    'urllib3',
    'certifi',
    'charset_normalizer',
    'idna',
    'typing_extensions',
    'ai.provider',
    'ai.sentinel_ai',
    'gui.pages.sentinel_ai_page',
]

for mod in tests:
    try:
        m = __import__(mod)
        ver = getattr(m, '__version__', 'no-version')
        print(f"OK: {mod} ({ver})")
    except Exception as ex:
        print(f"FAIL: {mod}")
        traceback.print_exc()
    print()

print()
print("=== Testing requests.post (HTTPS) ===")
try:
    import requests
    r = requests.post("https://generativelanguage.googleapis.com/", timeout=5, json={})
    print(f"HTTP status: {r.status_code}")
except Exception as ex:
    traceback.print_exc()

print()
print("=== DONE ===")
input("Press Enter to close...")
