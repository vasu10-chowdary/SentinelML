import sys
sys.path.insert(0, ".")

# Understand the scan result structure
from scanner.scan_engine import ScanState
print("ScanState values:", list(ScanState))

# Find the actual ScanResult class
import scanner.scan_engine as se
import inspect
classes = [(name, obj) for name, obj in inspect.getmembers(se, inspect.isclass)]
print("Classes in scan_engine:", [c[0] for c in classes])

# Check ScanResult
if hasattr(se, "ScanResult"):
    sr = se.ScanResult()
    print("ScanResult fields:", sr.__dict__)
