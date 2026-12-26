import time
t_start = time.time()

from gui.main_window import MainWindow

# Monkey patch _resolve_font
old_init = MainWindow.__init__
def new_init(self, *args, **kwargs):
    print(f"[{time.time()-t_start:.3f}s] Entering __init__")
    old_init(self, *args, **kwargs)
    print(f"[{time.time()-t_start:.3f}s] Exiting __init__")

import sys
import trace
tracer = trace.Trace(count=False, trace=True, ignoredirs=[sys.prefix, sys.exec_prefix])

# Actually, tracing everything is too much output. 
# Let's just use cProfile.
import cProfile, pstats, io
pr = cProfile.Profile()
pr.enable()
app = MainWindow()
pr.disable()
s = io.StringIO()
ps = pstats.Stats(pr, stream=s).sort_stats("cumulative")
ps.print_stats(15)
print(s.getvalue())

