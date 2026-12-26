import requests
import sys
import traceback

try:
    print("Testing requests inside PyInstaller...")
    r = requests.get("https://generativelanguage.googleapis.com")
    print("Status:", r.status_code)
except Exception as e:
    print("Exception:")
    traceback.print_exc()

input("Press Enter to exit...")
