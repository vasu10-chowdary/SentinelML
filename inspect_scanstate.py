import sys
sys.path.insert(0, ".")

print("=== TEST 5 --- Scan result construction from last real scan ===")
# Simulate a real scan result using the actual ScanState structure
from scanner.scan_engine import ScanState

# Build a mock result matching the real scan from the logs
sr = ScanState()
sr.state = sr.state  # keep default
print(f"ScanState defaults: state={sr.state}")
print(f"Available fields:", [f for f in dir(sr) if not f.startswith("_")])
