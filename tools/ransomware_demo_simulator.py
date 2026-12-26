"""
SentinelML V2 — Safe Ransomware Demo Simulator
===============================================
Harmless synthetic telemetry generator for academic demonstrations (--demo mode).

STRICT SAFETY GUARANTEES:
- NO file encryption or personal file modification/deletion.
- NO registry edits, Defender tampering, or shadow-copy (vssadmin) commands.
- NO persistence, network propagation, or malicious payloads.
- Runs synthetic 19-feature vectors through the REAL StandardScaler and
  trained RandomForestClassifier via MLPredictor. Probabilities and verdicts
  are NEVER hardcoded.
"""

from __future__ import annotations

import json
import os
import sys
import time
import threading
from dataclasses import dataclass
from datetime import datetime
from typing import Callable, Dict, Optional

import numpy as np

# Ensure project root is importable when invoked as a script
_PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

from ml.predictor import FEATURE_NAMES, MLPredictor
from scanner.scan_engine import ScanResult, ScanState, ScanType


@dataclass(frozen=True)
class SimulationScenario:
    key: str
    title: str
    description: str
    files_inspected: int
    directories_inspected: int
    features: Dict[str, float]


SCENARIOS: Dict[str, SimulationScenario] = {
    "benign": SimulationScenario(
        key="benign",
        title="Normal / Benign System",
        description=(
            "Synthetic telemetry profile representing a calm workstation with normal "
            "process count, low file entropy, zero injection/tampering flags, and low handle usage."
        ),
        files_inspected=1240,
        directories_inspected=118,
        features={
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
    ),
    "suspicious": SimulationScenario(
        key="suspicious",
        title="Suspicious Behaviour",
        description=(
            "Synthetic telemetry profile with elevated file entropy, anomalous thread counts, "
            "unsigned module observations, and shadow-copy/PowerShell reconnaissance signals."
        ),
        files_inspected=1580,
        directories_inspected=142,
        features={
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
    ),
    "ransomware": SimulationScenario(
        key="ransomware",
        title="Ransomware-Like Behaviour",
        description=(
            "Synthetic telemetry profile simulating mass high-entropy writes, crypto DLL spikes, "
            "shadow-copy command bursts, Defender service tampering, and abnormal thread/handle spikes."
        ),
        files_inspected=2150,
        directories_inspected=184,
        features={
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
    ),
}


def build_feature_vector(scenario_key: str) -> np.ndarray:
    """Build a (1, 19) float64 feature vector matching FEATURE_NAMES order."""
    if scenario_key not in SCENARIOS:
        raise ValueError(f"Unknown simulation scenario: {scenario_key!r}")
    feats = SCENARIOS[scenario_key].features
    ordered = [float(feats[name]) for name in FEATURE_NAMES]
    return np.array([ordered], dtype=np.float64)


def build_simulation_explanation(scan_result: ScanResult) -> str:
    """Build a clear, telemetry-grounded explanation from the actual model output."""
    scenario_title = getattr(scan_result, "scenario_title", "Simulated Scan")
    threat = getattr(scan_result, "threat_level", "ANALYSIS_ERROR")
    prob = float(getattr(scan_result, "ml_probability", 0.0))
    features_arr = getattr(scan_result, "_features", None)

    lines = [
        f"[SIMULATION MODE] Scenario: {scenario_title}",
        f"Model Output: {threat} (Malicious Probability = {prob * 100:.1f}%)",
        "",
    ]

    if threat == "SAFE":
        lines.append(
            "Interpretation: Evaluated through StandardScaler + RandomForestClassifier, "
            "the synthetic telemetry sits inside normal benign thresholds (< 50%). "
            "Entropy, handle counts, and process anomalies remain minimal."
        )
    elif threat == "WARNING":
        lines.append(
            "Interpretation: The RandomForestClassifier scored this telemetry in the WARNING band "
            "(50% - 89%). Elevated entropy, suspicious processes, and handle/thread anomalies "
            "warrant investigation and containment review."
        )
    elif threat == "CRITICAL":
        lines.append(
            "Interpretation: High-confidence ransomware-like behaviour (>= 90% threshold). "
            "Multiple coordinated indicators pushed tree votes sharply toward the malicious class."
        )
    else:
        lines.append(
            "Interpretation: Analysis did not complete normally; fail-safe barrier prevented SAFE classification."
        )

    if features_arr is not None and hasattr(features_arr, "shape") and features_arr.shape == (1, 19):
        vals = dict(zip(FEATURE_NAMES, features_arr[0].tolist()))
        highlights = [
            f"avg_entropy={vals['avg_entropy']:.2f} (max={vals['max_entropy']:.2f})",
            f"high_entropy_regions={int(vals['high_entropy_region_count'])}",
            f"suspicious_procs={int(vals['suspicious_process_count'])}",
            f"malfind_injections={int(vals['malfind_injection_count'])}",
            f"cmd_vssadmin={int(vals['cmd_vssadmin_count'])}",
            f"defender_tampering={int(vals['defender_tampering_count'])}",
            f"suspicious_threads={int(vals['suspicious_thread_count'])}",
        ]
        lines.append("")
        lines.append("Key Synthetic Indicators: " + ", ".join(highlights))

    lines.append("")
    lines.append("Note: Synthetic telemetry only — no real files or system settings were altered.")
    return "\n".join(lines)


def build_simulated_incident_report(scan_result: ScanResult) -> Dict[str, object]:
    """Build a structured simulated incident report dictionary (never touches real alerts.json)."""
    features_arr = getattr(scan_result, "_features", None)
    feature_map = {}
    if features_arr is not None and hasattr(features_arr, "shape") and features_arr.shape == (1, 19):
        feature_map = {name: float(val) for name, val in zip(FEATURE_NAMES, features_arr[0].tolist())}

    return {
        "report_type": "SIMULATED_INCIDENT_REPORT",
        "simulation_notice": "Generated in --demo SIMULATION MODE from synthetic telemetry. Not a real host infection.",
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "scenario_key": getattr(scan_result, "scenario_key", "unknown"),
        "scenario_title": getattr(scan_result, "scenario_title", "Simulated Scan"),
        "scan_state": scan_result.state.value,
        "verdict": scan_result.threat_level,
        "ml_probability": round(float(scan_result.ml_probability), 4),
        "duration_seconds": round(float(scan_result.elapsed_seconds), 2),
        "processes_analyzed": int(scan_result.processes_analyzed),
        "files_inspected": int(scan_result.files_inspected),
        "directories_inspected": int(scan_result.directories_inspected),
        "alert_isolation": "alerts_demo.json",
        "features": feature_map,
        "explanation": build_simulation_explanation(scan_result),
    }


def run_simulation(
    scenario_key: str,
    progress_callback: Optional[Callable[[ScanResult], None]] = None,
    cancel_event: Optional[threading.Event] = None,
    step_delay_s: float = 0.25,
) -> ScanResult:
    """
    Execute a safe, synthetic scan passing the scenario vector through the
    real StandardScaler and RandomForestClassifier.

    Returns a ScanResult object compatible with DashboardPage, ScanVisualizer,
    ThreatsPage, and SentinelAI.
    """
    if scenario_key not in SCENARIOS:
        res = ScanResult(scan_type=ScanType.QUICK, state=ScanState.ANALYSIS_ERROR)
        res.threat_level = "ANALYSIS_ERROR"
        res.error_message = f"Unknown scenario: {scenario_key}"
        return res

    scenario = SCENARIOS[scenario_key]
    t0 = time.perf_counter()

    result = ScanResult(scan_type=ScanType.QUICK, state=ScanState.SCANNING)
    result.simulated = True
    result.scenario_key = scenario.key
    result.scenario_title = scenario.title

    def _sleep_cancelable(seconds: float) -> bool:
        """Sleep in 50 ms slices; return True if cancelled."""
        steps = max(1, int(seconds / 0.05))
        for _ in range(steps):
            if cancel_event is not None and cancel_event.is_set():
                return True
            time.sleep(0.05)
        return cancel_event is not None and cancel_event.is_set()

    def _cancelled_result() -> ScanResult:
        result.cancelled = True
        result.state = ScanState.CANCELLED
        result.threat_level = "CANCELLED"
        result.ml_probability = 0.0
        result.ml_executed = False
        result.error_message = "Simulation cancelled by user"
        result.elapsed_seconds = time.perf_counter() - t0
        return result

    # Stage A: Synthetic Filesystem phase
    result.current_phase = "Filesystem"
    result.phase_progress = f"[SIMULATION] Filesystem: sampling {scenario.title}..."
    result.directories_inspected = scenario.directories_inspected // 2
    result.files_inspected = scenario.files_inspected // 2
    if progress_callback:
        progress_callback(result)
    if _sleep_cancelable(step_delay_s):
        return _cancelled_result()

    result.directories_inspected = scenario.directories_inspected
    result.files_inspected = scenario.files_inspected
    result.phase_progress = f"[SIMULATION] Filesystem: {scenario.files_inspected} synthetic files"
    if progress_callback:
        progress_callback(result)
    if _sleep_cancelable(step_delay_s):
        return _cancelled_result()

    # Stage B: Synthetic Process telemetry phase
    proc_total = int(scenario.features["total_processes"])
    result.current_phase = "Processes"
    result.processes_analyzed = proc_total // 2
    result.phase_progress = f"[SIMULATION] Processes: {result.processes_analyzed}/{proc_total}"
    if progress_callback:
        progress_callback(result)
    if _sleep_cancelable(step_delay_s):
        return _cancelled_result()

    result.processes_analyzed = proc_total
    result.phase_progress = f"[SIMULATION] Processes: {proc_total}/{proc_total} telemetry extracted"
    result.visibility = {
        "is_admin": True,
        "inspected": proc_total,
        "denied": 0,
        "skipped": 0,
        "total": proc_total,
        "denied_ratio": 0.0,
        "simulated": True,
    }
    if progress_callback:
        progress_callback(result)
    if _sleep_cancelable(step_delay_s):
        return _cancelled_result()

    # Stage C: Real ML Pipeline evaluation (StandardScaler + RandomForestClassifier)
    result.current_phase = "ML analysis"
    result.state = ScanState.ANALYZING
    result.phase_progress = "[SIMULATION] ML Analysis: scaling & Random Forest inference"
    if progress_callback:
        progress_callback(result)

    features_arr = build_feature_vector(scenario_key)
    result._features = features_arr

    predictor = MLPredictor()
    if not predictor.load_model():
        result.state = ScanState.SCAN_INCOMPLETE
        result.threat_level = "ANALYSIS_ERROR"
        result.ml_executed = False
        result.error_message = "ML model loading failed during simulation"
        result.elapsed_seconds = time.perf_counter() - t0
        return result

    prediction = predictor.predict(features_arr)
    if prediction is None:
        result.state = ScanState.SCAN_INCOMPLETE
        result.threat_level = "ANALYSIS_ERROR"
        result.ml_executed = False
        result.error_message = "ML prediction failed during simulation"
        result.elapsed_seconds = time.perf_counter() - t0
        return result

    threat_level, probability = prediction
    result.ml_executed = True
    result.ml_probability = float(probability)
    result.threat_level = threat_level
    result.state = ScanState.SAFE if threat_level == "SAFE" else ScanState.THREAT_DETECTED
    result.elapsed_seconds = time.perf_counter() - t0
    result.phase_progress = f"[SIMULATION] Complete: {threat_level} ({probability * 100:.1f}%)"
    result.simulation_explanation = build_simulation_explanation(result)
    result.simulated_incident_report = build_simulated_incident_report(result)
    return result


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description="SentinelML V2 Safe Ransomware Demo Simulator")
    parser.add_argument(
        "--scenario",
        choices=["benign", "suspicious", "ransomware", "all"],
        default="all",
        help="Scenario to run through the real StandardScaler + RandomForest model.",
    )
    parser.add_argument("--fast", action="store_true", help="Skip synthetic step delays.")
    parser.add_argument("--json", action="store_true", help="Print JSON output.")
    args = parser.parse_args()

    keys = ["benign", "suspicious", "ransomware"] if args.scenario == "all" else [args.scenario]
    delay = 0.0 if args.fast else 0.15
    reports = []

    for key in keys:
        res = run_simulation(key, step_delay_s=delay)
        rep = build_simulated_incident_report(res)
        reports.append(rep)
        if not args.json:
            print("=" * 72)
            print(f"Scenario:   {rep['scenario_title']} ({key})")
            print(f"Verdict:    {rep['verdict']} (state={rep['scan_state']})")
            print(f"Prob:       {rep['ml_probability']:.4f} ({rep['ml_probability']*100:.1f}%)")
            print(f"Duration:   {rep['duration_seconds']:.2f}s")
            print(f"Isolation:  {rep['alert_isolation']}")
            print("-" * 72)
            print(rep["explanation"])

    if args.json:
        print(json.dumps(reports, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
