with open("gui/pages/dashboard.py", "r", encoding="utf-8", errors="ignore") as f:
    content = f.read()

if "self._last_scan_result = None  # Set after first scan completes" in content:
    print("PASS dashboard.py: _last_scan_result initialized in __init__")
else:
    print("FAIL dashboard.py: _last_scan_result init NOT found")

with open("gui/pages/sentinel_ai_page.py", "r", encoding="utf-8", errors="ignore") as f:
    content2 = f.read()

if 'getattr(self._main_window._pages["dashboard"], "_last_scan_result", None)' in content2:
    print("PASS sentinel_ai_page.py: safe getattr access in place")
else:
    print("FAIL sentinel_ai_page.py: getattr fix NOT found")

if "AI_TEST_OK" in content2 or "lambda: self._run_query" in content2:
    print("FAIL: Diagnostic auto-trigger still present!")
else:
    print("PASS: No diagnostic patches remain")

if 'self.after(1000, lambda: self._show_page("sentinel_ai"))' in open("gui/main_window.py", "r", encoding="utf-8", errors="ignore").read():
    print("FAIL: main_window.py still has diagnostic auto-switch!")
else:
    print("PASS: main_window.py is clean")
