from gui.main_window import MainWindow

mw = MainWindow()
# force build pages
mw.update_idletasks()
mw._switch_page("dashboard")
mw._switch_page("threats")

threats_page = mw._pages.get("threats")
if threats_page:
    print("threats master:", threats_page.master)
    print("MainWindow:", mw)
    print("Does master have _pages?", hasattr(threats_page.master, "_pages"))
    print("Does MainWindow have _pages?", hasattr(mw, "_pages"))
    try:
        dashboard = threats_page.master._pages.get("dashboard")
        print("Found dashboard via master:", dashboard)
    except Exception as e:
        print("Error finding dashboard:", e)
