import subprocess
print("Running test_req.exe...")
p = subprocess.Popen(["dist/test_req.exe"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.PIPE)
out, err = p.communicate(input=b"\n", timeout=10)
print(out.decode("utf-8", errors="ignore"))
print(err.decode("utf-8", errors="ignore"))
