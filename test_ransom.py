import customtkinter as ctk
import time
from gui.main_window import MainWindow

root = ctk.CTk()
win = MainWindow()

def check_pages():
    try:
        win._show_page("ransomware")
        print("Ransomware page rendered successfully!")
    except Exception as e:
        print(f"Error loading Ransomware page: {e}")
        import traceback
        traceback.print_exc()
    root.destroy()

root.after(1500, check_pages)
root.mainloop()
