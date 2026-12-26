import os
filepath = 'gui/main_window.py'
with open(filepath, 'r', encoding='utf-8') as f:
    content = f.read()

# Fix the broken nav items properly
old_nav_items = """        nav_items = [
            ("dashboard",     "Dashboard",    "-  "),
            ("threats",       "Threat Log",   "[S]ï¸ "),
            ("architecture",  "Architecture", "- --ï¸ "),
            ("settings",      "Settings",     "™ï¸ "),
        ]"""

new_nav_items = """        nav_items = [
            ("dashboard",     "Dashboard",    "[*]"),
            ("threats",       "Threat Log",   "[!]"),
            ("sentinel_ai",   "SentinelAI",   "[AI]"),
            ("architecture",  "Architecture", "[?]"),
            ("settings",      "Settings",     "[*]"),
        ]"""

if "sentinel_ai" not in content:
    content = content.replace(old_nav_items, new_nav_items)

# Add to _build_pages
old_build_pages = """        page_classes = {
            "dashboard":     DashboardPage,
            "threats":       ThreatsPage,
            "architecture":  ArchitecturePage,
            "settings":      SettingsPage,
        }"""

new_build_pages = """        from gui.pages.sentinel_ai_page import SentinelAIPage
        page_classes = {
            "dashboard":     DashboardPage,
            "threats":       ThreatsPage,
            "sentinel_ai":   SentinelAIPage,
            "architecture":  ArchitecturePage,
            "settings":      SettingsPage,
        }"""
        
content = content.replace(old_build_pages, new_build_pages)

# Fix other broken emoji
content = content.replace('\\U0001f6e1', '[ S ]')

with open(filepath, 'w', encoding='utf-8') as f:
    f.write(content)
print("Updated main_window.py")
