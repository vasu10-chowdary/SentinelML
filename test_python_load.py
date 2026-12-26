import sys
sys.path.insert(0, ".")
from ml.predictor import MLPredictor

p = MLPredictor()
res = p.load_model()
print("Python load_model result:", res)
