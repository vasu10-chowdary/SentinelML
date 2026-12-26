from gui.main_window import MainWindow
import customtkinter as ctk

app = ctk.CTk()
mw = MainWindow(app)
threats_page = mw._pages.get("threats")
if threats_page:
    print("threats master:", threats_page.master)
    print("threats master master:", threats_page.master.master)
    print("MainWindow:", mw)
    print("mw._pages:", mw._pages)
