import sys
sys.path.insert(0, ".")
# simulate what happens:
# self._main_window._pages["dashboard"]._last_scan_result
# when DashboardPage doesn't have _last_scan_result attribute

class FakeDash:
    pass  # no _last_scan_result

d = FakeDash()
try:
    x = d._last_scan_result
    print("OK:", x)
except AttributeError as e:
    print("AttributeError:", e)
