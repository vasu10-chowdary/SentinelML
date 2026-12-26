with open('gui/main_window.py', 'r', encoding='utf-8') as f:
    content = f.read()

old_build_pages = """    def _build_pages(self) -> None:
        \"\"\"Instantiate each page frame and place it in column 1.\"\"\"
        from gui.pages.sentinel_ai_page import SentinelAIPage
        page_classes = {
            "dashboard":     DashboardPage,
            "threats":       ThreatsPage,
            "sentinel_ai":   SentinelAIPage,
            "architecture":  ArchitecturePage,
            "settings":      SettingsPage,
        }
        for uid, cls in page_classes.items():
            frame = cls(self, config=self._config)
            frame.grid(row=0, column=1, sticky="nsew")
            frame.grid_remove()         # hidden until shown
            self._pages[uid] = frame"""

new_build_pages = """    def _build_pages(self) -> None:
        \"\"\"Register page classes for lazy loading.\"\"\"
        from gui.pages.sentinel_ai_page import SentinelAIPage
        self._page_classes = {
            "dashboard":     DashboardPage,
            "threats":       ThreatsPage,
            "sentinel_ai":   SentinelAIPage,
            "architecture":  ArchitecturePage,
            "settings":      SettingsPage,
        }"""

content = content.replace(old_build_pages, new_build_pages)

old_show_page = """    def _show_page(self, uid: str) -> None:
        if self._current_page == uid:
            return

        # Hide old page
        if self._current_page and self._current_page in self._pages:
            self._pages[self._current_page].grid_remove()

        # Reset all nav button colours
        for key, btn in self._nav_btns.items():
            btn.configure(
                fg_color=C["accent"] if key == uid else "transparent",
                text_color=C["white"] if key == uid else C["muted"],
            )

        # Show new page
        self._pages[uid].grid()
        self._current_page = uid
        log.debug("Switched to page: %s", uid)"""

new_show_page = """    def _show_page(self, uid: str) -> None:
        if self._current_page == uid:
            return

        # Hide old page
        if self._current_page and self._current_page in self._pages:
            self._pages[self._current_page].grid_remove()

        # Lazy load new page if not instantiated
        if uid not in self._pages:
            log.info("Lazy loading page: %s", uid)
            cls = self._page_classes[uid]
            frame = cls(self, config=self._config)
            frame.grid(row=0, column=1, sticky="nsew")
            self._pages[uid] = frame

        # Reset all nav button colours
        for key, btn in self._nav_btns.items():
            btn.configure(
                fg_color=C["accent"] if key == uid else "transparent",
                text_color=C["white"] if key == uid else C["muted"],
            )

        # Show new page
        self._pages[uid].grid()
        self._current_page = uid
        log.debug("Switched to page: %s", uid)"""

content = content.replace(old_show_page, new_show_page)

with open('gui/main_window.py', 'w', encoding='utf-8') as f:
    f.write(content)
print("Lazy loading applied to main_window.py")
