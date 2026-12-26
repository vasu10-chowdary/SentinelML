from gui.main_window import MainWindow
import sys
sys.stdout.reconfigure(encoding="utf-8")
mw = MainWindow()
mw._on_nav_click("dashboard")
mw._on_nav_click("threats")

threats_page = mw._pages.get("threats")
if threats_page:
    print("Does master have _pages?", hasattr(threats_page.master, "_pages"))
    print("Does master.master have _pages?", hasattr(threats_page.master.master, "_pages"))
    print("threats_page.master:", type(threats_page.master))
    print("threats_page.master.master:", type(threats_page.master.master))
