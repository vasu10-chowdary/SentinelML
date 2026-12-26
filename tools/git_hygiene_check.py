"""Git hygiene and source file verification script for G1.
"""
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

def run_git(args):
    res = subprocess.run(["git"] + args, cwd=REPO_ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    return res

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()

def get_git_object_sha256(git_ref_path):
    # git show tag:path
    res = subprocess.run(["git", "show", git_ref_path], cwd=REPO_ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if res.returncode != 0:
        return None
    h = hashlib.sha256(res.stdout)
    return h.hexdigest()

def main():
    print("=" * 80)
    print("G1: GIT HYGIENE AND SOURCE INTEGRITY CHECK")
    print("=" * 80)

    # 1. Deleted files between pre-stall-fix and HEAD
    print("\n--- 1. Deleted Files by Top-Level Folder ---")
    res = run_git(["diff", "--name-only", "--diff-filter=D", "pre-stall-fix..HEAD"])
    deleted_files = [line.strip() for line in res.stdout.strip().splitlines() if line.strip()]
    
    top_level_counts = {}
    target_exts = {".py", ".pkl", ".json", ".ico", ".md", ".iss", ".spec", ".bat"}
    deleted_target_files = []

    for f in deleted_files:
        parts = Path(f).parts
        top_folder = parts[0] if len(parts) > 1 else "(root)"
        top_level_counts[top_folder] = top_level_counts.get(top_folder, 0) + 1
        
        ext = Path(f).suffix.lower()
        if ext in target_exts:
            deleted_target_files.append(f)

    for folder, count in sorted(top_level_counts.items()):
        print(f"  {folder:30s}: {count:5d} deleted files")
    print(f"  {'TOTAL':30s}: {len(deleted_files):5d} deleted files")

    print(f"\nDeleted files with extensions {sorted(list(target_exts))}: {len(deleted_target_files)}")
    for f in deleted_target_files:
        print(f"  - {f}")
    
    # 2. Verify SHA256 of models/saved_model.pkl, scaler.pkl, metrics.json
    print("\n--- 2. SHA256 Verification against pre-stall-fix ---")
    model_files = [
        "models/saved_model.pkl",
        "models/scaler.pkl",
        "models/metrics.json"
    ]
    for rel_path in model_files:
        disk_path = REPO_ROOT / rel_path
        disk_hash = sha256_file(disk_path)
        git_hash = get_git_object_sha256(f"pre-stall-fix:{rel_path}")
        match = (disk_hash == git_hash)
        print(f"{rel_path}:")
        print(f"  pre-stall-fix : {git_hash}")
        print(f"  current disk  : {disk_hash}")
        print(f"  Match?        : {'MATCH (IDENTICAL)' if match else 'MISMATCH'}")
        assert match, f"SHA256 mismatch on {rel_path}!"

    # 3. Check tracking of .venv-build, build/, dist/, __pycache__
    print("\n--- 3. Tracking Status of Build & Cache Artifacts ---")
    res_tracked = run_git(["ls-files"])
    tracked_files = [line.strip() for line in res_tracked.stdout.strip().splitlines() if line.strip()]
    
    prefixes = [".venv-build", "build", "dist", "__pycache__"]
    tracked_by_prefix = {p: [] for p in prefixes}
    for f in tracked_files:
        for p in prefixes:
            if f == p or f.startswith(p + "/") or f.startswith(p + "\\") or f"/{p}/" in f:
                tracked_by_prefix[p].append(f)

    for p in prefixes:
        print(f"  Tracked in {p:15s}: {len(tracked_by_prefix[p])} files")

    # 4. Repo size before untracking
    print("\n--- 4. Repo Size (git count-objects -vH) ---")
    res_size = run_git(["count-objects", "-vH"])
    print("Before untracking:")
    print(res_size.stdout.strip())

if __name__ == "__main__":
    main()
