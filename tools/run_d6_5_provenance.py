import os
import sys
import json
import time
from pathlib import Path
import sklearn
import joblib

print("=" * 80)
print("SENTINELML D6-5 PROVENANCE AUDIT")
print("=" * 80)

# 1. Print models/metrics.json
metrics_path = Path("models/metrics.json")
print("\n--- 1. Contents of models/metrics.json ---")
if metrics_path.exists():
    try:
        with open(metrics_path, "r", encoding="utf-8") as f:
            metrics_data = json.load(f)
        print(json.dumps(metrics_data, indent=2))
    except Exception as e:
        print(f"Error reading metrics.json: {e}")
else:
    print("models/metrics.json does NOT exist.")

# 2. Pickles metadata, sklearn version, file timestamps
print("\n--- 2. Pickle Metadata & Environment ---")
print(f"Current scikit-learn version in runtime: {sklearn.__version__}")

for p_name in ["models/saved_model.pkl", "models/scaler.pkl"]:
    p = Path(p_name)
    if p.exists():
        stat = p.stat()
        mtime = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(stat.st_mtime))
        ctime = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(stat.st_ctime))
        size = stat.st_size
        print(f"\nFile: {p_name}")
        print(f"  Size: {size:,} bytes")
        print(f"  Modified: {mtime}")
        print(f"  Created:  {ctime}")
        
        try:
            obj = joblib.load(p)
            print(f"  Object type: {type(obj)}")
            # Check for sklearn version attribute in object
            skl_ver = getattr(obj, "_sklearn_version", None)
            print(f"  Object _sklearn_version: {skl_ver}")
            for attr in ["n_features_in_", "n_samples_seen_", "classes_", "n_classes_", "n_outputs_"]:
                if hasattr(obj, attr):
                    print(f"  {attr}: {getattr(obj, attr)}")
        except Exception as e:
            print(f"  Error inspecting object: {e}")

# 3. Search project's parent folder and Downloads folder for notebooks, scripts, CSV/Parquet
print("\n--- 3. Dataset & Script Search (Parent & Downloads) ---")
parent_dir = Path("..").resolve()
downloads_dir = Path.home() / "Downloads"

search_dirs = list(set([parent_dir, downloads_dir]))
print(f"Searching directories: {[str(d) for d in search_dirs]}")

FEATURE_NAMES = [
    "total_processes","suspicious_process_count","avg_entropy","max_entropy",
    "high_entropy_region_count","malfind_injection_count","crypto_dll_count",
    "cmd_vssadmin_count","network_connection_count","unique_external_ips",
    "file_handle_count","registry_handle_count","orphan_process_count",
    "powershell_process_count","unsigned_module_count","suspicious_mutex_count",
    "abnormal_privilege_count","suspicious_thread_count","defender_tampering_count",
]

found_notebooks = []
found_train_scripts = []
found_matching_datasets = []

for s_dir in search_dirs:
    if not s_dir.exists():
        continue
    # Non-recursive or shallow walk in parent/Downloads to avoid searching huge unrelated directories
    try:
        for entry in os.scandir(s_dir):
            if entry.is_file():
                fpath = Path(entry.path)
                fname = fpath.name.lower()
                
                # Check for notebooks
                if fname.endswith(".ipynb"):
                    found_notebooks.append(str(fpath))
                    
                # Check for train scripts
                if fname.startswith("train") and fname.endswith(".py"):
                    found_train_scripts.append(str(fpath))
                    
                # Check CSV / Parquet
                if fname.endswith(".csv"):
                    try:
                        with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                            header_line = f.readline()
                        # Count matching feature names
                        matches = [fn for fn in FEATURE_NAMES if fn.lower() in header_line.lower()]
                        if len(matches) >= 5:
                            found_matching_datasets.append((str(fpath), len(matches), header_line.strip()[:200]))
                    except Exception:
                        pass
                elif fname.endswith(".parquet"):
                    # Check parquet header using pyarrow or fastparquet if available
                    try:
                        import pyarrow.parquet as pq
                        schema = pq.read_schema(fpath)
                        col_names = [col.name.lower() for col in schema]
                        matches = [fn for fn in FEATURE_NAMES if fn.lower() in col_names]
                        if len(matches) >= 5:
                            found_matching_datasets.append((str(fpath), len(matches), str(col_names[:10])))
                    except Exception:
                        pass
    except Exception as e:
        print(f"Error scanning {s_dir}: {e}")

print(f"\nNotebooks found (*.ipynb): {len(found_notebooks)}")
for nb in found_notebooks:
    print(f"  - {nb}")
if not found_notebooks:
    print("  None")

print(f"\nTraining scripts found (train*.py): {len(found_train_scripts)}")
for ts in found_train_scripts:
    print(f"  - {ts}")
if not found_train_scripts:
    print("  None")

print(f"\nDatasets found (>=5 feature matches in header): {len(found_matching_datasets)}")
for ds, count, hdr in found_matching_datasets:
    print(f"  - {ds} ({count} features matched): {hdr}")
if not found_matching_datasets:
    print("  None")

# 4. Check git log --all, branches, stashes
print("\n--- 4. Git History Audit ---")
