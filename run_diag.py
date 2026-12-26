import subprocess
import time

result = subprocess.run(
    ["dist/SentinelML_Diag.exe"],
    capture_output=True,
    text=True,
    timeout=20,
    input="",
    encoding="utf-8",
    errors="replace",
    cwd="."
)
print("=== STDOUT ===")
print(result.stdout)
print("=== STDERR ===")
print(result.stderr)
print(f"=== Exit code: {result.returncode} ===")
