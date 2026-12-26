"""
SentinelML V2 — Standalone External Ransomware Demo Simulator
==============================================================
Independent, completely harmless external telemetry generator for academic
demonstrations. Operates separately from the main SentinelML application.

STRICT SAFETY GUARANTEES:
- NO file encryption or personal file modification/deletion/renaming.
- NO registry changes, Defender tampering, or shadow-copy deletion.
- NO persistence mechanisms, network propagation, or real malware payloads.
- Publishes ONLY a harmless JSON synthetic 19-feature telemetry heartbeat to
  %LOCALAPPDATA%/SentinelML/external_telemetry.json so SentinelML's trained
  StandardScaler + RandomForestClassifier can evaluate it live.
- Automatically removes the telemetry file when stopped (Ctrl+C, SIGTERM,
  --duration timeout, or --stop).

Usage:
  python demo/fake_ransomware.py --scenario benign
  python demo/fake_ransomware.py --scenario suspicious
  python demo/fake_ransomware.py --scenario ransomware
  python demo/fake_ransomware.py --stop
"""

from __future__ import annotations

import argparse
import atexit
import json
import os
import signal
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, List

FEATURE_NAMES: List[str] = [
    "total_processes",
    "suspicious_process_count",
    "avg_entropy",
    "max_entropy",
    "high_entropy_region_count",
    "malfind_injection_count",
    "crypto_dll_count",
    "cmd_vssadmin_count",
    "network_connection_count",
    "unique_external_ips",
    "file_handle_count",
    "registry_handle_count",
    "orphan_process_count",
    "powershell_process_count",
    "unsigned_module_count",
    "suspicious_mutex_count",
    "abnormal_privilege_count",
    "suspicious_thread_count",
    "defender_tampering_count",
]

SCENARIOS: Dict[str, Dict[str, object]] = {
    "benign": {
        "title": "Normal / Benign System (External Simulator)",
        "files_inspected": 1240,
        "directories_inspected": 118,
        "features": {
            "total_processes": 75.0,
            "suspicious_process_count": 0.0,
            "avg_entropy": 4.20,
            "max_entropy": 5.80,
            "high_entropy_region_count": 0.0,
            "malfind_injection_count": 0.0,
            "crypto_dll_count": 3.0,
            "cmd_vssadmin_count": 0.0,
            "network_connection_count": 18.0,
            "unique_external_ips": 3.0,
            "file_handle_count": 250.0,
            "registry_handle_count": 45.0,
            "orphan_process_count": 1.0,
            "powershell_process_count": 0.0,
            "unsigned_module_count": 0.0,
            "suspicious_mutex_count": 0.0,
            "abnormal_privilege_count": 0.0,
            "suspicious_thread_count": 2.0,
            "defender_tampering_count": 0.0,
        },
    },
    "suspicious": {
        "title": "Suspicious Behaviour (External Simulator)",
        "files_inspected": 1580,
        "directories_inspected": 142,
        "features": {
            "total_processes": 105.0,
            "suspicious_process_count": 4.0,
            "avg_entropy": 6.40,
            "max_entropy": 7.40,
            "high_entropy_region_count": 12.0,
            "malfind_injection_count": 5.0,
            "crypto_dll_count": 8.0,
            "cmd_vssadmin_count": 3.0,
            "network_connection_count": 55.0,
            "unique_external_ips": 14.0,
            "file_handle_count": 720.0,
            "registry_handle_count": 160.0,
            "orphan_process_count": 4.0,
            "powershell_process_count": 2.0,
            "unsigned_module_count": 4.0,
            "suspicious_mutex_count": 1.0,
            "abnormal_privilege_count": 2.0,
            "suspicious_thread_count": 18.0,
            "defender_tampering_count": 1.0,
        },
    },
    "ransomware": {
        "title": "Ransomware-Like Behaviour (External Simulator)",
        "files_inspected": 2150,
        "directories_inspected": 184,
        "features": {
            "total_processes": 135.0,
            "suspicious_process_count": 14.0,
            "avg_entropy": 7.60,
            "max_entropy": 7.98,
            "high_entropy_region_count": 42.0,
            "malfind_injection_count": 16.0,
            "crypto_dll_count": 14.0,
            "cmd_vssadmin_count": 7.0,
            "network_connection_count": 95.0,
            "unique_external_ips": 38.0,
            "file_handle_count": 1300.0,
            "registry_handle_count": 260.0,
            "orphan_process_count": 11.0,
            "powershell_process_count": 6.0,
            "unsigned_module_count": 12.0,
            "suspicious_mutex_count": 4.0,
            "abnormal_privilege_count": 8.0,
            "suspicious_thread_count": 40.0,
            "defender_tampering_count": 5.0,
        },
    },
}


def get_telemetry_path() -> Path:
    localappdata = os.environ.get("LOCALAPPDATA", "")
    if localappdata:
        base = Path(localappdata) / "SentinelML"
    else:
        base = Path.home() / "AppData" / "Local" / "SentinelML"
    base.mkdir(parents=True, exist_ok=True)
    return base / "external_telemetry.json"


def build_payload(scenario_key: str, started_at: str, ttl_seconds: float = 4.0) -> dict:
    if scenario_key not in SCENARIOS:
        raise ValueError(f"Unknown scenario: {scenario_key}")
    spec = SCENARIOS[scenario_key]
    feat_map = spec["features"]
    ordered_values = [float(feat_map[name]) for name in FEATURE_NAMES]
    now = time.time()
    return {
        "source": "demo/fake_ransomware.py",
        "simulated": True,
        "pid": os.getpid(),
        "scenario": scenario_key,
        "scenario_title": spec["title"],
        "started_at": started_at,
        "updated_at": datetime.now().isoformat(timespec="seconds"),
        "expires_at": now + ttl_seconds,
        "ttl_seconds": ttl_seconds,
        "feature_names": FEATURE_NAMES,
        "features": ordered_values,
        "files_inspected": int(spec["files_inspected"]),
        "directories_inspected": int(spec["directories_inspected"]),
        "processes_analyzed": int(feat_map["total_processes"]),
    }


def write_telemetry(payload: dict, path: Path) -> None:
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    tmp.replace(path)


def clear_telemetry(path: Path | None = None) -> bool:
    target = path or get_telemetry_path()
    try:
        if target.exists():
            target.unlink(missing_ok=True)
            return True
    except Exception:
        pass
    return False


def main() -> int:
    parser = argparse.ArgumentParser(
        description="SentinelML V2 Standalone Safe External Ransomware Telemetry Simulator"
    )
    parser.add_argument(
        "--scenario",
        choices=["benign", "suspicious", "ransomware"],
        default="ransomware",
        help="Synthetic telemetry scenario to stream.",
    )
    parser.add_argument(
        "--duration",
        type=float,
        default=0.0,
        help="Optional run duration in seconds (0 = run until Ctrl+C).",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=1.0,
        help="Heartbeat refresh interval in seconds (default: 1.0).",
    )
    parser.add_argument(
        "--stop",
        action="store_true",
        help="Clear any active external simulated telemetry and exit.",
    )
    args = parser.parse_args()

    telemetry_path = get_telemetry_path()

    if args.stop:
        cleared = clear_telemetry(telemetry_path)
        print(f"External telemetry cleared={cleared}: {telemetry_path}")
        return 0

    stop_requested = False

    def _handle_signal(_signum, _frame):
        nonlocal stop_requested
        stop_requested = True

    signal.signal(signal.SIGINT, _handle_signal)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_signal)

    atexit.register(clear_telemetry, telemetry_path)

    started_at = datetime.now().isoformat(timespec="seconds")
    ttl = max(3.0, args.interval * 4.0)
    t_start = time.time()

    print("=" * 72)
    print("SentinelML V2 — Safe External Ransomware Telemetry Simulator")
    print("=" * 72)
    print(f"Scenario : {SCENARIOS[args.scenario]['title']} ({args.scenario})")
    print(f"PID      : {os.getpid()}")
    print(f"Channel  : {telemetry_path}")
    print("Safety   : Harmless synthetic JSON telemetry only. No files modified.")
    print("Control  : Run 'Fast Live Scan' in SentinelML; press Ctrl+C to stop.")
    print("-" * 72)

    try:
        while not stop_requested:
            payload = build_payload(args.scenario, started_at, ttl_seconds=ttl)
            write_telemetry(payload, telemetry_path)
            if args.duration > 0 and (time.time() - t_start) >= args.duration:
                break
            time.sleep(min(args.interval, 0.25) if args.duration > 0 else args.interval)
    finally:
        clear_telemetry(telemetry_path)
        print("\nSimulator stopped cleanly. External simulated telemetry cleared.")

    return 0


if __name__ == "__main__":
    sys.exit(main())
