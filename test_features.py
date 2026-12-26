import sys
sys.path.insert(0, ".")
from scanner.live_scanner import LiveScanner
from ml.predictor import MLPredictor

s = LiveScanner()
f = s.scan_system()
print("Feature count:", len(f[0]))
print("Feature shape:", f.shape)
print("Features:", f)
