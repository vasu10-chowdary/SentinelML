import time
t_start = time.time()
from gui.main_window import MainWindow

old_show = MainWindow._show_page
def new_show(self, uid):
    t0 = time.time()
    old_show(self, uid)
    print(f"_show_page({uid}) took {time.time()-t0:.3f}s")

old_sidebar = MainWindow._build_sidebar
def new_sidebar(self):
    t0 = time.time()
    old_sidebar(self)
    print(f"_build_sidebar took {time.time()-t0:.3f}s")

MainWindow._show_page = new_show
MainWindow._build_sidebar = new_sidebar

t0 = time.time()
app = MainWindow()
print(f"MainWindow() took {time.time()-t0:.3f}s")
