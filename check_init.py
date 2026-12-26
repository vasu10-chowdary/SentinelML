with open("gui/pages/dashboard.py", "r", encoding="utf-8", errors="ignore") as f:
    lines = f.readlines()

# Find __init__ and the first self. assignment after it
in_init = False
init_insert_pos = None
for i, line in enumerate(lines):
    if "def __init__" in line and "DashboardPage" not in line or ("def __init__" in line):
        in_init = True
    if in_init and "self." in line and "=" in line and "_last_scan_result" not in line:
        # Find a good spot - after first self.xxx = in __init__
        if init_insert_pos is None:
            init_insert_pos = i
        
print("Checking if _last_scan_result is initialized:")
for i, line in enumerate(lines):
    if "__init__" in line:
        print(f"  {i}: {line.rstrip().encode('ascii', 'ignore').decode('ascii')}")
        # Check next 30 lines for _last_scan_result init
        for j in range(i+1, min(i+50, len(lines))):
            if "_last_scan_result" in lines[j] and "=" in lines[j] and "self." in lines[j]:
                print(f"  FOUND at {j}: {lines[j].rstrip()}")
                break
            if "def " in lines[j] and j > i+1:
                print(f"  NOT FOUND - next def at {j}")
                break
