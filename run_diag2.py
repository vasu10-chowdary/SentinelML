import subprocess
result = subprocess.run(
    ["dist/SentinelML_Diag2.exe"],
    capture_output=True, text=True, timeout=15,
    encoding="utf-8", errors="replace", cwd="."
)
print("=== STDOUT ===")
print(result.stdout)
print("=== STDERR ===")
print(result.stderr)
print(f"=== Exit code: {result.returncode} ===")
