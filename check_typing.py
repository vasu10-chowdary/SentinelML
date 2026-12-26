with open("exe_full_contents.txt", "r", encoding="utf-8", errors="ignore") as f:
    for line in f:
        if "typing" in line.lower():
            print(line.rstrip())
