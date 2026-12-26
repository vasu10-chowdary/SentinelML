import sys
sys.path.insert(0, ".")
import inspect
from scanner.scan_engine import ScanResult
print(inspect.getsource(ScanResult))
