import time
t_start = time.time()

def log_time(msg):
    print(f"[{time.time()-t_start:.3f}s] {msg}")

old_init = __import__("gui.main_window").main_window.MainWindow.__init__

def new_init(self, *args, **kwargs):
    log_time("Entering MainWindow.__init__")
    super(type(self), self).__init__()
    log_time("CustomTkinter __init__ done")
    
    import customtkinter as ctk
    ctk.set_appearance_mode("dark")
    import config as cfg
    self._config = cfg.load()
    log_time("Config loaded")
    
    self.title("TEST")
    self.geometry("800x600")
    
    from gui.main_window import _resolve_font
    self._font = _resolve_font()
    log_time("Font resolved")
    
    self._pages = {}
    self._nav_btns = {}
    
    # Fake build layout
    self.grid_rowconfigure(0, weight=1)
    
    log_time("Exiting MainWindow.__init__")

__import__("gui.main_window").main_window.MainWindow.__init__ = new_init

app = __import__("gui.main_window").main_window.MainWindow()
log_time("Finished")
