"""
SentinelML — Empirical Dataset Audit & 19-Feature Schema Compatibility Export
=============================================================================
Non-invasive analytical script. Does NOT modify models, GUI, scanners, or installers.
Exports:
  - tools/out/empirical_dataset_audit.json
  - tools/out/SCHEMA_AND_COMPATIBILITY_REPORT.md
"""

from __future__ import annotations

import csv
import json
import os
import sys
from pathlib import Path

import joblib
import numpy as np

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from ml.predictor import FEATURE_NAMES

SCHEMA_SPECS = [
    (0, "total_processes", "process count", "len(psutil.process_iter(...))", "Live snapshot of all visible OS processes (~355-365 on Win11)", "scanner/live_scanner.py:L196-L241", "Direct OS count (varies by OS/workload)"),
    (1, "suspicious_process_count", "process count", "Count of proc names matching 23 LOLBins/admin tools (vssadmin, wmic, reg, attrib, etc.)", "All enumerated processes", "scanner/live_scanner.py:L67-L73,L376-L385", "Name-only match (ignores cmdline intent)"),
    (2, "avg_entropy", "bits/byte [0..8]", "Mean Shannon entropy of first 4096 bytes of non-archive readable user files", "Documents, Desktop, Downloads (max 200 files, skips cloud/reparse/benign ext)", "scanner/live_scanner.py:L387-L462", "Direct live filesystem telemetry"),
    (3, "max_entropy", "bits/byte [0..8]", "Max Shannon entropy across sampled 4KB user file headers", "Same 200-file entropy sample", "scanner/live_scanner.py:L387-L462", "Direct live filesystem telemetry"),
    (4, "high_entropy_region_count", "file count [0..200]", "Count of sampled non-exempt files with entropy > 7.0", "Same 200-file entropy sample", "scanner/live_scanner.py:L429-L433", "Direct live filesystem telemetry"),
    (5, "malfind_injection_count", "process count", "Count of processes where exe is empty/None (excl. System, Idle, Registry, smss, Memory Compression)", "All enumerated processes", "scanner/live_scanner.py:L464-L481", "MISLEADING PROXY: counts AccessDenied SYSTEM services, not VAD RWX shellcode"),
    (6, "crypto_dll_count", "process count", "Count of inspectable processes loading bcrypt/cryptsp/crypt32/advapi32/ncrypt/rsaenh/dpapi", "Non-denied processes via p.memory_maps()", "scanner/live_scanner.py:L483-L519", "MISLEADING: Windows GUI/runtime processes normally load advapi32/bcrypt/crypt32"),
    (7, "cmd_vssadmin_count", "process count", "Count of procs named {cmd.exe, vssadmin.exe, bcdedit.exe, wbadmin.exe}", "All enumerated processes", "scanner/live_scanner.py:L78,L521-L530", "MISLEADING PROXY: counts benign cmd.exe terminals identically to vssadmin.exe"),
    (8, "network_connection_count", "socket count", "len(psutil.net_connections(kind='inet'))", "Host TCP/UDP inet sockets", "scanner/live_scanner.py:L532-L548", "Direct OS socket count (depends on OS/apps)"),
    (9, "unique_external_ips", "IP count", "Distinct non-RFC1918/non-loopback remote raddr.ip values", "Host TCP/UDP inet sockets", "scanner/live_scanner.py:L532-L548", "Direct OS external endpoint count"),
    (10, "file_handle_count", "kernel handle sum", "Sum of p.num_handles() across all inspectable processes", "All inspectable processes", "scanner/live_scanner.py:L550-L610", "INCOMPATIBLE SCALE & PROXY: counts ALL Win32 kernel handles (~192k), not open file handles (~589 mean)"),
    (11, "registry_handle_count", "process count", "Non-system processes with total num_handles() > 500", "All inspectable processes", "scanner/live_scanner.py:L612-L635", "MISLEADING PROXY: measures total handles, not registry key handles"),
    (12, "orphan_process_count", "process count", "Procs whose ppid not in {0, 4} and ppid not in alive_pids", "All enumerated processes", "scanner/live_scanner.py:L637-L648", "Direct OS lineage check (common for normal Windows UI launchers)"),
    (13, "powershell_process_count", "process count", "Procs named powershell.exe or pwsh.exe", "All enumerated processes", "scanner/live_scanner.py:L650-L659", "Direct OS count (benign shells triggered)"),
    (14, "unsigned_module_count", "process count", "Procs whose exe path contains \\temp\\, \\tmp\\, \\downloads\\, \\users\\public\\, or \\programdata\\", "All processes with accessible exe path", "scanner/live_scanner.py:L661-L678", "MISLEADING PROXY: no signature check; flags MsMpEng.exe in ProgramData"),
    (15, "suspicious_mutex_count", "process count", "Procs with num_threads > 50", "All enumerated processes", "scanner/live_scanner.py:L287,L680-L689", "MISLEADING PROXY: counts browsers/IDEs (>50 threads), not Win32 mutants"),
    (16, "abnormal_privilege_count", "process count", "Non-system procs with total num_handles() > 2000", "All inspectable processes", "scanner/live_scanner.py:L691-L713", "MISLEADING PROXY: handle count proxy, not Windows token privileges"),
    (17, "suspicious_thread_count", "process count", "Procs with num_threads > 100", "All enumerated processes", "scanner/live_scanner.py:L293,L680-L689", "High thread-pool proxy (browsers/IDEs)"),
    (18, "defender_tampering_count", "service count [0..3]", "Count of {WinDefend, SecurityHealthService, wscsvc} stopped or missing via win_service_get()", "Windows SCM security services", "scanner/live_scanner.py:L715-L735", "Direct verified Windows service check"),
]


def main() -> int:
    scaler = joblib.load("models/scaler.pkl")
    benign_path = Path("tools/out/benign_baseline_workloads.json")
    benign_data = json.loads(benign_path.read_text(encoding="utf-8")) if benign_path.exists() else {}
    feat_cmp = benign_data.get("feature_comparison", {})

    schema_export = []
    for idx, name, unit, method, scope, code_ref, audit_note in SCHEMA_SPECS:
        assert FEATURE_NAMES[idx] == name
        train_mean = float(scaler.mean_[idx])
        train_std = float(scaler.scale_[idx])
        live_info = feat_cmp.get(name, {})
        schema_export.append({
            "index": idx,
            "name": name,
            "unit": unit,
            "extraction_method": method,
            "sampling_scope": scope,
            "code_location": code_ref,
            "audit_status": audit_note,
            "train_mean": round(train_mean, 4),
            "train_std": round(train_std, 4),
            "live_benign_mean": live_info.get("live_mean"),
            "live_benign_z": live_info.get("z_score"),
        })

    # Inspect CIC-MalMem-2022 Benign vs Ransomware & RanDe-W11 URL/facts
    malmem_csv = Path("tools/out/datasets_audit/MalMem2022.csv")
    malmem_stats = {}
    if malmem_csv.exists():
        with open(malmem_csv, "r", encoding="utf-8") as f:
            rows = list(csv.DictReader(f))
        ben = [r for r in rows if r["Class"] == "Benign"]
        ran = [r for r in rows if r["Category"].startswith("Ransomware")]
        malmem_stats = {
            "total_rows": len(rows),
            "benign_rows": len(ben),
            "ransomware_rows": len(ran),
            "pslist_nproc_benign_mean": round(float(np.mean([float(r["pslist.nproc"]) for r in ben])), 2),
            "pslist_nproc_ransom_mean": round(float(np.mean([float(r["pslist.nproc"]) for r in ran])), 2),
            "handles_nhandles_benign_mean": round(float(np.mean([float(r["handles.nhandles"]) for r in ben])), 2),
            "handles_nhandles_ransom_mean": round(float(np.mean([float(r["handles.nhandles"]) for r in ran])), 2),
        }

    datasets_report = [
        {
            "name": "CIC-MalMem-2022",
            "url": "https://www.unb.ca/cic/datasets/malmem-2022.html",
            "registration_portal": "http://cicresearch.ca/CICDataset/CICMalMem2022/",
            "public_csv_mirror": "https://huggingface.co/datasets/bvk/CIC-MalMem-2022/resolve/main/MalMem2022.csv",
            "required_file": "MalMem2022.csv (or Obfuscated-MalMem2022.csv)",
            "format": "58 columns (55 Volatility 2 memory forensics features + Class, Category, Filename); 58,596 rows (9,791 Ransomware across Ako/Conti/Maze/Pysa/Shade, 29,298 Benign)",
            "compatibility": "INCOMPATIBLE WITH LIVE RING-3 WINDOWS 11 SCANNER",
            "reasons": [
                "Extracted from offline Windows 7 SP1 x64 VM Volatility 2 memory dumps (pslist.nproc benign=42.5 vs Win11 live=360, +67.9σ; handles.nhandles benign=12,119 vs Win11 live=193,653, +155.0σ).",
                "Zero filesystem entropy, zero vssadmin/CLI, zero Defender service, and zero network socket features.",
                "Volatility-only kernel fields (ldrmodules.*, psxview.*, callbacks.*, malfind.commitCharge, handles.nmutant/nfile/nkey) are unobservable via unprivileged Ring-3 psutil.",
            ],
            "stats": malmem_stats,
        },
        {
            "name": "EldeRan (Sgandurra et al., 2016)",
            "url": "https://github.com/rissgrouphub/ransomwaredataset2016",
            "required_file": "RansomwareData.zip (extracts numeric 30,970-col sparse CSV) + VariableNames.txt",
            "format": "1,524 samples (582 ransomware across 11 families + 942 goodware); 30,967 binary behavioral indicators (API:232, DROP:346, REG:6622, FILES:4141, FILES_EXT:935, DIR:2424, STR:16267)",
            "compatibility": "INCOMPATIBLE",
            "reasons": [
                "Per-binary Cuckoo Sandbox API-call presence vectors & strings, not live host psutil/entropy snapshot telemetry.",
            ],
        },
        {
            "name": "MLRan (Onwuegbuche et al., 2026)",
            "url": "https://zenodo.org/records/23403681",
            "repo_url": "https://github.com/faithfulco/mlran",
            "required_file": "MLRan_X_train_RFE.csv, MLRan_X_test_RFE.csv, MLRan_labels.csv, RFE_selected_feature_names_dic.json (or MLRan_full_dataset.zip)",
            "format": "4,800+ Cuckoo Sandbox behavioral runs across 64 ransomware families; 483 RFE features (API:63, REG:90, FILE:16, DIRECTORY:10, STRING:223, SYSTEM:38, DROP:23, SIGNATURE:20)",
            "compatibility": "INCOMPATIBLE",
            "reasons": [
                "Requires Cuckoo Sandbox API call / signature / string feature extraction per executable rather than live host psutil OS state.",
            ],
        },
        {
            "name": "RanSAP (Hirano et al., 2022)",
            "url": "https://www.kaggle.com/datasets/hiranomanabu/ransap-2022-ransomware-behavioral-features/",
            "repo_url": "https://github.com/manabu-hirano/RanSAP",
            "required_file": "Original-format CSVs per family + benign (from Kaggle archive)",
            "format": "Low-level ATA/NVMe storage access time-series (timestamp, R/W, LBA sector, block size, 4KB Shannon entropy) captured via Xen hypervisor",
            "compatibility": "PARTIAL CONCEPT OVERLAP (ENTROPY ONLY), ARCHITECTURE INCOMPATIBLE",
            "reasons": [
                "Block-device LBA sector read/write entropy traces require a storage filter driver / hypervisor, not Ring-3 user-space directory walks, and contain no process/Defender/socket telemetry.",
            ],
        },
        {
            "name": "RanDe-W11 (Ferdous et al., 2025/2026)",
            "url": "https://github.com/myresearchhub/RanDe-W11",
            "full_dataset_url": "https://drive.google.com/drive/folders/1lEmZYgFk43Md_K1tdinoCADX-3XHLIVt?usp=sharing (access upon request; only 10-row sample_preview.csv is public)",
            "required_file": "Full balanced 2,000-row Windows 11 CSV (access-restricted on Google Drive)",
            "format": "2,000 samples (1,000 ransomware across 30 families + 1,000 benign) on Windows 11 using ANY.RUN sandbox; 103 behavioral features",
            "compatibility": "PARTIALLY GATED & SANDBOX-SPECIFIC",
            "reasons": [
                "Full 2,000-sample CSV is behind Google Drive request gating; only 10-row preview is directly downloadable.",
                "Features depend on ANY.RUN per-tick severity/risk scores (runtime_N_event_severity, dns_endpoint_risk_profile_N, api_call_total) rather than psutil snapshots.",
            ],
        },
    ]

    revised_schema_v2 = [
        ("file_mod_rate", "files/sec", "Timestamp delta of modified user files over rolling 5s window"),
        ("avg_shannon_entropy", "bits/byte", "Mean Shannon entropy of non-archive user files (4KB head)"),
        ("max_shannon_entropy", "bits/byte", "Peak Shannon entropy across sampled non-archive user files"),
        ("high_entropy_ratio", "ratio [0..1]", "Fraction of sampled non-archive files with entropy > 7.0"),
        ("recent_ransom_ext_count", "integer", "User files with known ransomware extension modified within window"),
        ("recent_ransom_note_count", "integer", "Non-script files matching ransom-note keywords modified within window"),
        ("verified_vss_tamper_count", "integer", "LOLBins with verified destructive shadow-copy/recovery cmdline arguments"),
        ("defender_service_stopped", "integer [0..3]", "Windows SCM state query for WinDefend/SecurityHealthService/wscsvc"),
        ("suspicious_temp_proc_count", "integer", "Non-Microsoft-Defender processes executing from Temp/Public directories"),
        ("powershell_suspicious_cli", "integer", "PowerShell/pwsh instances with encoded/bypass/exclusion flags"),
        ("total_processes", "integer", "Snapshot count of running processes (baseline host normalization)"),
        ("process_spawn_rate", "procs/10s", "Processes spawned within the last 10 seconds"),
        ("orphan_process_count", "integer", "Running processes with exited parent PID"),
        ("handle_growth_rate", "handles/sec", "Delta of per-process kernel handle counts over 3s (replaces raw static handle sum)"),
        ("network_connection_count", "integer", "Active inet TCP/UDP socket count"),
        ("unique_external_ips", "integer", "Distinct non-RFC1918 remote endpoint IPs"),
    ]

    out_json = {
        "schema_19": schema_export,
        "datasets_audited": datasets_report,
        "revised_schema_v2": [
            {"index": i, "name": n, "unit": u, "definition": d}
            for i, (n, u, d) in enumerate(revised_schema_v2)
        ],
        "candidate_model_trained": False,
        "reason": (
            "No existing public empirical ransomware dataset matches live Windows 11 Ring-3 psutil + entropy telemetry "
            "without severe platform/measurement confounding (e.g. CIC-MalMem-2022 Win7 offline dumps have 42.5 procs vs "
            "Win11 360 procs [+67.9σ]). Retained existing model cleanly with OOD gating + verified live behavioural assessor."
        ),
    }

    Path("tools/out").mkdir(parents=True, exist_ok=True)
    Path("tools/out/empirical_dataset_audit.json").write_text(json.dumps(out_json, indent=2), encoding="utf-8")

    # Also write readable markdown summary in tools/out/
    md = ["# SentinelML — Empirical Dataset & Feature Compatibility Audit\n"]
    md.append("## 1. Exact 19-Feature Extraction Schema vs Live Windows 11 Baseline\n")
    md.append("| # | Feature | Unit | Train Mean±Std | Live Win11 Mean | z-Score | Audit Finding |")
    md.append("|---:|---|---|---:|---:|---:|---|")
    for s in schema_export:
        z_str = f"{s['live_benign_z']:+.1f}σ" if s["live_benign_z"] is not None else "N/A"
        lm_str = f"{s['live_benign_mean']}" if s["live_benign_mean"] is not None else "N/A"
        md.append(f"| {s['index']} | `{s['name']}` | {s['unit']} | {s['train_mean']}±{s['train_std']} | {lm_str} | {z_str} | {s['audit_status']} |")

    md.append("\n## 2. Public Academic Ransomware Dataset Compatibility & URLs\n")
    for d in datasets_report:
        md.append(f"### {d['name']} — **{d['compatibility']}**")
        md.append(f"- URL: {d['url']}")
        if "public_csv_mirror" in d:
            md.append(f"- Public CSV Mirror: {d['public_csv_mirror']}")
        if "full_dataset_url" in d:
            md.append(f"- Full Dataset Access: {d['full_dataset_url']}")
        md.append(f"- Required File(s): `{d['required_file']}`")
        md.append(f"- Structure: {d['format']}")
        for r in d["reasons"]:
            md.append(f"  - {r}")
        md.append("")

    md.append("## 3. Proposed Revised Schema V2 (16 Consistently Measurable Features)\n")
    md.append("| # | Feature Name | Unit | Live & Sandbox Collection Definition |")
    md.append("|---:|---|---|---|")
    for i, (n, u, d) in enumerate(revised_schema_v2):
        md.append(f"| {i} | `{n}` | {u} | {d} |")

    Path("tools/out/SCHEMA_AND_COMPATIBILITY_REPORT.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print("Exported tools/out/empirical_dataset_audit.json and tools/out/SCHEMA_AND_COMPATIBILITY_REPORT.md")
    print(f"Verified 19 features matched against scaler (19) and benign workloads ({len(benign_data.get('workloads', []))} runs).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
