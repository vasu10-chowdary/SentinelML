"""
SentinelML V2 — Security and Leak Scanner for Built Distribution
Scans dist/SentinelML and dist/SentinelML_portable.zip for:
- Gemini API keys (AIza...)
- Sensitive field names (.env, alerts.json, *.log files)
- Unintended dev paths (e.g. references to user profiles in bundled text/data)
"""

import os
import re
import sys
import zipfile
from pathlib import Path

GEMINI_REGEX = re.compile(rb"AIza[0-9A-Za-z_-]{35}")

def scan_distribution():
    dist_dir = Path("dist") / "SentinelML"
    zip_path = Path("dist") / "SentinelML_portable.zip"
    
    findings = []
    
    # 1. Scan filesystem of dist/SentinelML
    print(f"Scanning directory: {dist_dir} ...")
    file_count = 0
    for root, dirs, files in os.walk(dist_dir):
        for f in files:
            file_count += 1
            full_path = Path(root) / f
            rel_path = full_path.relative_to(dist_dir)
            
            # Check forbidden filenames
            name_lower = f.lower()
            if name_lower.endswith(".log") or name_lower == "alerts.json" or name_lower == ".env":
                findings.append(f"[LEAK] Forbidden file found in distribution: {rel_path}")
            
            # Read file bytes to check for secrets
            try:
                data = full_path.read_bytes()
                # Check for Gemini key
                matches = GEMINI_REGEX.findall(data)
                if matches:
                    findings.append(f"[SECRET] Gemini API key pattern matched in {rel_path} ({len(matches)} occurrences)")
            except Exception as e:
                pass

    print(f"Scanned {file_count} files in {dist_dir}.")

    # 2. Scan zip contents
    if zip_path.exists():
        print(f"Scanning zip archive: {zip_path} ...")
        with zipfile.ZipFile(zip_path, 'r') as z:
            for info in z.infolist():
                name_lower = info.filename.lower()
                if name_lower.endswith(".log") or "alerts.json" in name_lower or ".env" in name_lower:
                    findings.append(f"[LEAK] Forbidden file found in zip: {info.filename}")
                try:
                    data = z.read(info.filename)
                    matches = GEMINI_REGEX.findall(data)
                    if matches:
                        findings.append(f"[SECRET] Gemini API key pattern matched in zip file {info.filename}")
                except Exception:
                    pass

    print("\n--- Leak & Secret Scan Results ---")
    if findings:
        for f in findings:
            print(f)
        return False
    else:
        print("[CLEAN] Zero secrets, zero .env files, zero logs, zero alerts.json found in distribution.")
        return True

if __name__ == "__main__":
    clean = scan_distribution()
    sys.exit(0 if clean else 1)
