"""
SentinelML V2 — Integrated Scan Engine
========================================
Combines filesystem scanning, process analysis, and ML threat detection.

CRITICAL: This is a REAL scan engine, not a fake UI.

Scan States:
- IDLE: No scan running
- SCANNING: Filesystem/process enumeration in progress
- ANALYZING: ML analysis in progress
- COMPLETE: Scan finished successfully
- THREAT_DETECTED: Threats found
- SAFE: No threats detected (only if scan completed successfully)
- SCAN_INCOMPLETE: Scan failed or was cancelled
- ERROR: Critical error occurred

IMPORTANT: SAFE is NOT a fallback. If scanning fails, report SCAN_INCOMPLETE.
"""

import sys
import time
import threading
import logging
from enum import Enum
from pathlib import Path
from typing import List, Dict, Optional, Callable
from dataclasses import dataclass, field

from scanner.filesystem_scanner import FilesystemScanner, ScanStats as FilesystemStats
from scanner.live_scanner import LiveScanner

log = logging.getLogger("sentinel.scanner.engine")


def _is_demo_mode_authorized() -> bool:
    """Return True only when SentinelML is explicitly running in --demo mode."""
    if "--demo" in sys.argv:
        return True
    try:
        import demo_data
        return bool(demo_data.is_demo_mode())
    except Exception:
        return False


class ScanState(Enum):
    """Scan state machine states."""
    IDLE = "idle"
    SCANNING = "scanning"
    ANALYZING = "analyzing"
    COMPLETE = "complete"
    THREAT_DETECTED = "threat_detected"
    SAFE = "safe"
    SCAN_INCOMPLETE = "scan_incomplete"
    ANALYSIS_ERROR = "analysis_error"  # ML or prediction failure
    OUT_OF_DISTRIBUTION = "out_of_distribution"  # Telemetry outside training domain (unreliable)
    ERROR = "error"  # Critical system error
    CANCELLED = "cancelled"  # Explicitly cancelled by user (never SAFE)


class ScanType(Enum):
    """Types of scans available."""
    QUICK = "quick"
    FULL = "full"
    CUSTOM = "custom"
    PROCESS = "process"


@dataclass
class ScanResult:
    """Complete scan results."""
    scan_type: ScanType
    state: ScanState
    
    # Filesystem scanning
    files_inspected: int = 0
    directories_inspected: int = 0
    files_skipped: int = 0
    access_denied: int = 0
    filesystem_errors: int = 0
    suspicious_files: List[str] = field(default_factory=list)
    
    # Process scanning
    processes_analyzed: int = 0
    process_errors: int = 0
    
    # ML analysis
    ml_executed: bool = False
    ml_probability: float = 0.0
    threat_level: str = "ANALYSIS_ERROR"  # Default to ERROR, not UNKNOWN or SAFE
    raw_threat_level: str = "ANALYSIS_ERROR"
    ood_detected: bool = False
    ood_details: Dict[str, object] = field(default_factory=dict)
    ml_reliability: str = "UNAVAILABLE"

    # Primary Risk Display Provenance (never confuses behavioural index with ML probability)
    primary_risk_percent: Optional[float] = None
    primary_risk_label: str = "Unavailable"
    primary_classification: str = "INCONCLUSIVE"
    detection_engine: str = "None"

    # Independent live behavioural assessment (defaults to Inconclusive until checks complete)
    behavioral_assessment: Dict[str, object] = field(
        default_factory=lambda: {
            "verdict": "Inconclusive.",
            "status_code": "INCONCLUSIVE",
            "summary": "Live behavioural checks did not complete.",
            "checks_completed": 0,
            "checks_total": 5,
            "sufficient_evidence": False,
            "coverage_ratio": 0.0,
            "risk_score_available": False,
            "behavioral_risk_score": None,
            "behavioral_risk_percent": None,
            "risk_classification": "INCONCLUSIVE",
            "risk_breakdown": [],
            "insufficiency_reasons": ["Scan incomplete or cancelled."],
            "verified_observations": [],
            "heuristic_estimates": [],
            "caveat": "Scan did not finish all verification phases. Not a guarantee that the system is safe.",
        }
    )
    
    # Process visibility metadata
    visibility: Dict[str, object] = field(default_factory=dict)
    current_phase: str = ""
    phase_progress: str = ""

    # Simulation / external telemetry provenance
    simulated: bool = False
    scenario_key: str = ""
    scenario_title: str = ""
    external_source: str = ""

    # Timing
    elapsed_seconds: float = 0.0
    inference_ms: float = 0.0
    
    # Status
    cancelled: bool = False
    error_message: str = ""
    
    def was_successful(self) -> bool:
        """
        Check if scan completed successfully with valid security classification.
        
        **SECURITY-CRITICAL:** Returns True ONLY if scan completed AND produced
        a valid threat classification (SAFE, WARNING, or CRITICAL).
        
        Returns False for:
        - SCAN_INCOMPLETE (scan didn't finish)
        - ANALYSIS_ERROR (ML/prediction failed)
        - CANCELLED (scan was cancelled)
        - ERROR (critical system error)
        - Any other non-success state
        """
        return self.state in [ScanState.SAFE, ScanState.THREAT_DETECTED]


class CompoundCancelEvent:
    """Helper event that checks both ScanEngine cancellation and external cancel_event."""
    def __init__(self, engine, external_event=None):
        self._engine = engine
        self._external = external_event

    def is_set(self) -> bool:
        return (
            self._engine._cancel_requested
            or self._engine._cancel_event.is_set()
            or (self._external is not None and self._external.is_set())
        )


class ScanEngine:
    """
    Integrated scan engine combining filesystem, process, and ML analysis.
    
    This performs REAL scanning, not simulated.
    """
    
    def __init__(self):
        self._state = ScanState.IDLE
        self._filesystem_scanner = FilesystemScanner()
        self._process_scanner = LiveScanner()
        self._cancel_requested = False
        self._cancel_event = threading.Event()
        self._progress_callback: Optional[Callable[[ScanResult], None]] = None
    
    def scan(self,
             scan_type: ScanType,
             custom_paths: Optional[List[Path]] = None,
             progress_callback: Optional[Callable[[ScanResult], None]] = None,
             cancel_event=None) -> ScanResult:
        """
        Perform a security scan.
        
        Args:
            scan_type: Type of scan to perform
            custom_paths: Paths for custom scan (required if scan_type is CUSTOM)
            progress_callback: Called periodically with progress updates
            cancel_event: Optional threading.Event to request cancellation
        
        Returns:
            ScanResult with complete results
        """
        log.info("Starting %s scan", scan_type.value)
        
        self._state = ScanState.SCANNING
        self._cancel_requested = False
        self._cancel_event.clear()
        self._progress_callback = progress_callback
        active_cancel = CompoundCancelEvent(self, cancel_event)
        
        from utils.scan_instrumentation import (
            start_watchdog, stop_watchdog, kick_watchdog
        )
        
        start_watchdog(15)
        scan_start = time.time()
        result = ScanResult(scan_type=scan_type, state=ScanState.SCANNING)
        
        try:
            def is_cancelled() -> bool:
                return self._cancel_requested or (cancel_event is not None and cancel_event.is_set())

            if is_cancelled():
                result.cancelled = True
                result.state = ScanState.CANCELLED
                result.threat_level = "CANCELLED"
                result.ml_probability = 0.0
                result.error_message = "Scan cancelled by user"
                result.elapsed_seconds = time.time() - scan_start
                self._state = ScanState.CANCELLED
                return result

            # Check isolated external simulator telemetry ONLY when demo mode is explicitly authorized
            ext_payload = None
            if scan_type != ScanType.CUSTOM:
                if _is_demo_mode_authorized():
                    try:
                        from scanner.external_telemetry import read_active_external_telemetry
                        ext_payload = read_active_external_telemetry()
                    except Exception as ext_err:
                        log.debug("External telemetry check skipped: %s", ext_err)
                else:
                    try:
                        from utils.paths import get_external_telemetry_path
                        t_path = get_external_telemetry_path()
                        if t_path.exists():
                            log.warning(
                                "External synthetic telemetry detected in NORMAL mode (%s) — REJECTED. Launch with --demo to evaluate synthetic telemetry.",
                                t_path,
                            )
                    except Exception:
                        pass

            if ext_payload is not None:
                import numpy as np
                result.simulated = True
                result.scenario_key = str(ext_payload.get("scenario", "external"))
                result.scenario_title = str(ext_payload.get("scenario_title", "External Simulation"))
                result.external_source = str(ext_payload.get("source", "demo/fake_ransomware.py"))

                result.current_phase = "Filesystem"
                result.files_inspected = int(ext_payload.get("files_inspected", 0))
                result.directories_inspected = int(ext_payload.get("directories_inspected", 0))
                result.phase_progress = f"[SIMULATED] Filesystem: {result.files_inspected:,} synthetic files"
                self._update_progress(result)
                if is_cancelled():
                    result.cancelled = True
                    result.state = ScanState.CANCELLED
                    result.threat_level = "CANCELLED"
                    result.ml_probability = 0.0
                    result.error_message = "Scan cancelled by user"
                    result.elapsed_seconds = time.time() - scan_start
                    self._state = ScanState.CANCELLED
                    return result

                result.current_phase = "Processes"
                proc_cnt = int(ext_payload.get("processes_analyzed", int(ext_payload["features"][0])))
                result.processes_analyzed = proc_cnt
                result.visibility = {
                    "is_admin": True,
                    "inspected": proc_cnt,
                    "denied": 0,
                    "skipped": 0,
                    "total": proc_cnt,
                    "denied_ratio": 0.0,
                    "simulated": True,
                }
                result._features = np.array([[float(x) for x in ext_payload["features"]]], dtype=np.float64)
                result.phase_progress = f"[SIMULATED] Processes: {proc_cnt}/{proc_cnt} synthetic telemetry"
                self._update_progress(result)
                if is_cancelled():
                    result.cancelled = True
                    result.state = ScanState.CANCELLED
                    result.threat_level = "CANCELLED"
                    result.ml_probability = 0.0
                    result.error_message = "Scan cancelled by user"
                    result.elapsed_seconds = time.time() - scan_start
                    self._state = ScanState.CANCELLED
                    return result

                result.behavioral_assessment = {
                    "verdict": f"Simulated Scenario ({result.scenario_title})",
                    "status_code": "SIMULATED",
                    "summary": "Live host checks skipped; evaluating harmless synthetic 19-feature telemetry.",
                    "checks_completed": 0,
                    "checks_total": 0,
                    "sufficient_evidence": False,
                    "insufficiency_reasons": ["Simulated telemetry active (--demo)."],
                    "verified_observations": [],
                    "heuristic_estimates": [],
                    "caveat": "Simulated synthetic telemetry only — not a live host assessment.",
                }

                filesystem_success = True
                process_success = True
            else:
                # Determine scan scope
                scan_paths = self._determine_scan_paths(scan_type, custom_paths)
                if not scan_paths and scan_type != ScanType.PROCESS:
                    log.error("No valid scan paths determined")
                    result.state = ScanState.SCAN_INCOMPLETE
                    result.error_message = "No valid scan paths"
                    return result
                
                log.info("Scan scope: %d paths", len(scan_paths))
                
                # Phase 1: Filesystem scanning (if not process-only)
                filesystem_success = True
                if scan_type != ScanType.PROCESS:
                    result.current_phase = "Filesystem"
                    result.phase_progress = "Filesystem: starting..."
                    self._update_progress(result)
                    filesystem_success = self._scan_filesystem(scan_paths, result, cancel_event=active_cancel)
                    
                    if is_cancelled():
                        result.cancelled = True
                        result.state = ScanState.CANCELLED
                        result.threat_level = "CANCELLED"
                        result.ml_probability = 0.0
                        result.error_message = "Scan cancelled by user"
                        result.elapsed_seconds = time.time() - scan_start
                        self._state = ScanState.CANCELLED
                        return result
                
                # Phase 2: Process scanning
                result.current_phase = "Processes"
                result.phase_progress = "Processes: inspecting..."
                self._update_progress(result)
                process_success = self._scan_processes(result, cancel_event=active_cancel)
                result.visibility = self._process_scanner.get_visibility()
                
                if is_cancelled():
                    result.cancelled = True
                    result.state = ScanState.CANCELLED
                    result.threat_level = "CANCELLED"
                    result.ml_probability = 0.0
                    result.error_message = "Scan cancelled by user"
                    result.elapsed_seconds = time.time() - scan_start
                    self._state = ScanState.CANCELLED
                    return result
            
            # Phase 3: ML analysis
            if process_success:
                result.current_phase = "ML analysis"
                result.phase_progress = "ML Analysis: evaluating risk"
                self._state = ScanState.ANALYZING
                result.state = ScanState.ANALYZING
                self._update_progress(result)
                
                if is_cancelled():
                    result.cancelled = True
                    result.state = ScanState.CANCELLED
                    result.threat_level = "CANCELLED"
                    result.ml_probability = 0.0
                    result.error_message = "Scan cancelled by user"
                    result.elapsed_seconds = time.time() - scan_start
                    self._state = ScanState.CANCELLED
                    return result

                ml_success = self._run_ml_analysis(result)
            else:
                ml_success = False
            
            # Compute independent live behavioural assessment on non-simulated scans
            if not result.simulated:
                try:
                    from scanner.behavioral_assessor import assess_live_behavior
                    fs_obs = self._filesystem_scanner.get_observations()
                    live_obs = self._process_scanner.get_verified_observations()
                    feat_map = getattr(self._process_scanner, "_feature_values", None) or {}
                    result.behavioral_assessment = assess_live_behavior(
                        scan_type=scan_type.value,
                        filesystem_completed=filesystem_success,
                        process_completed=process_success,
                        ml_completed=ml_success,
                        files_inspected=result.files_inspected,
                        processes_analyzed=result.processes_analyzed,
                        fs_errors=result.filesystem_errors,
                        visibility=result.visibility,
                        fs_observations=fs_obs,
                        live_observations=live_obs,
                        feature_values=feat_map,
                    )
                except Exception as beh_err:
                    log.warning("Live behavioural assessment unavailable: %s", beh_err)

            # Determine final state
            result.elapsed_seconds = time.time() - scan_start
            
            # **SECURITY-CRITICAL: NEVER classify as SAFE if any component failed**
            if not filesystem_success or not process_success or not ml_success:
                # Critical component failed - determine type of failure
                result.state = ScanState.SCAN_INCOMPLETE
                
                # Build detailed error message
                failed_components = []
                if not filesystem_success:
                    failed_components.append("filesystem")
                if not process_success:
                    failed_components.append("process")
                if not ml_success:
                    failed_components.append("ML analysis")
                
                result.error_message = f"Scan incomplete: {', '.join(failed_components)} failed"
                result.threat_level = "ANALYSIS_ERROR"  # Explicitly mark as error
                result.ml_probability = 0.0  # Reset probability to prevent misinterpretation
                result.primary_risk_percent = None
                result.primary_risk_label = "Unavailable"
                result.primary_classification = "INCONCLUSIVE"
                result.detection_engine = "Inconclusive (Scan Incomplete)"
                
                log.error("[WARN]️ CRITICAL: Scan incomplete (filesystem=%s, process=%s, ml=%s)",
                         filesystem_success, process_success, ml_success)
                log.error("[WARN]️ CRITICAL: NO SECURITY CLASSIFICATION AVAILABLE - returning SCAN_INCOMPLETE")
                
            # Only classify if ALL components succeeded
            elif result.ml_executed and (result.ood_detected or result.threat_level == "UNRELIABLE_OOD"):
                result.state = ScanState.OUT_OF_DISTRIBUTION
                beh = result.behavioral_assessment or {}
                if beh.get("sufficient_evidence") and beh.get("behavioral_risk_percent") is not None:
                    result.primary_risk_percent = float(beh["behavioral_risk_percent"])
                    result.primary_risk_label = "Behavioural Risk Score"
                    result.primary_classification = str(beh.get("risk_classification", "LOW RISK"))
                    result.detection_engine = "Behavioural Risk Engine (Live)"
                else:
                    result.primary_risk_percent = None
                    result.primary_risk_label = "Unavailable"
                    result.primary_classification = "INCONCLUSIVE"
                    result.detection_engine = "Inconclusive (Insufficient Evidence)"
                log.warning(
                    "OUT OF DISTRIBUTION: Raw score=%.2f (%s) flagged unreliable; behavioural=%s (%s) — %s",
                    result.ml_probability,
                    result.raw_threat_level,
                    result.primary_risk_percent,
                    result.primary_classification,
                    result.error_message,
                )
            elif result.threat_level == "CRITICAL" or result.ml_probability >= 0.9:
                result.state = ScanState.THREAT_DETECTED
                result.primary_risk_percent = round(float(result.ml_probability) * 100.0, 1)
                result.primary_risk_label = "ML Probability (Simulated)" if result.simulated else "ML Probability"
                result.primary_classification = "CRITICAL"
                result.detection_engine = (
                    "ML Random Forest (Simulated Telemetry)" if result.simulated else "ML Random Forest (Live)"
                )
                log.warning("THREAT DETECTED: %.2f probability", result.ml_probability)
            elif result.threat_level == "WARNING" or result.ml_probability >= 0.5:
                result.state = ScanState.THREAT_DETECTED
                result.primary_risk_percent = round(float(result.ml_probability) * 100.0, 1)
                result.primary_risk_label = "ML Probability (Simulated)" if result.simulated else "ML Probability"
                result.primary_classification = "WARNING"
                result.detection_engine = (
                    "ML Random Forest (Simulated Telemetry)" if result.simulated else "ML Random Forest (Live)"
                )
                log.info("WARNING: Suspicious activity detected (%.2f)", result.ml_probability)
            elif result.ml_executed and result.threat_level in ["SAFE", "LOW"]:
                # **SECURITY-CRITICAL: Only allow SAFE if ML explicitly returned SAFE**
                result.state = ScanState.SAFE
                result.primary_risk_percent = round(float(result.ml_probability) * 100.0, 1)
                result.primary_risk_label = "ML Probability (Simulated)" if result.simulated else "ML Probability"
                result.primary_classification = "SAFE"
                result.detection_engine = (
                    "ML Random Forest (Simulated Telemetry)" if result.simulated else "ML Random Forest (Live)"
                )
                log.info("Scan complete: SAFE (%.2f probability)", result.ml_probability)
            else:
                # ML didn't execute properly or returned unexpected value
                result.state = ScanState.SCAN_INCOMPLETE
                result.error_message = f"Invalid analysis result: threat_level={result.threat_level}, ml_executed={result.ml_executed}"
                result.threat_level = "ANALYSIS_ERROR"
                result.primary_risk_percent = None
                result.primary_risk_label = "Unavailable"
                result.primary_classification = "INCONCLUSIVE"
                result.detection_engine = "Inconclusive (Invalid Analysis)"
                log.error("[WARN]️ CRITICAL: Invalid scan result - ML executed=%s, threat_level=%s",
                         result.ml_executed, result.threat_level)
            
            self._state = result.state
            return result
            
        except Exception as e:
            log.error("Scan failed with exception: %s", e, exc_info=True)
            result.state = ScanState.ANALYSIS_ERROR
            result.threat_level = "ANALYSIS_ERROR"
            result.ml_probability = 0.0
            result.error_message = str(e)
            result.elapsed_seconds = time.time() - scan_start
            self._state = ScanState.ANALYSIS_ERROR
            return result
        finally:
            stop_watchdog()
    
    def _determine_scan_paths(self, 
                             scan_type: ScanType,
                             custom_paths: Optional[List[Path]]) -> List[Path]:
        """
        Determine which paths to scan based on scan type.
        
        Args:
            scan_type: Type of scan
            custom_paths: Custom paths (for CUSTOM scan)
        
        Returns:
            List of paths to scan
        """
        if scan_type == ScanType.CUSTOM:
            if not custom_paths:
                log.error("Custom scan requested but no paths provided")
                return []
            return [p for p in custom_paths if p.exists()]
        
        elif scan_type == ScanType.PROCESS:
            # Process-only scan, no filesystem paths
            return []
        
        elif scan_type == ScanType.QUICK:
            # Quick scan: critical user folders only
            from utils.platform_utils import get_monitored_directories
            paths = get_monitored_directories()
            log.info("Quick scan: %d monitored directories", len(paths))
            return paths
        
        elif scan_type == ScanType.FULL:
            # Full scan: all monitored directories plus system areas
            from utils.platform_utils import get_monitored_directories
            paths = get_monitored_directories()
            
            # Add user home directory root
            home = Path.home()
            if home not in paths:
                paths.append(home)
            
            log.info("Full scan: %d directories", len(paths))
            return paths
        
        return []
    
    def _scan_filesystem(self, paths: List[Path], result: ScanResult, cancel_event=None) -> bool:
        """
        Perform filesystem scanning.
        
        Args:
            paths: Paths to scan
            result: ScanResult to update
            cancel_event: Optional cancellation event
        
        Returns:
            True if successful, False if failed
        """
        try:
            log.info("Filesystem scanning: %d paths", len(paths))
            last_fs_update = 0.0
            
            def progress(stats: FilesystemStats):
                nonlocal last_fs_update
                # Update result with filesystem progress
                result.files_inspected = stats.files_inspected
                result.directories_inspected = stats.directories_inspected
                result.files_skipped = stats.files_skipped
                result.access_denied = stats.access_denied
                result.filesystem_errors = stats.errors
                result.suspicious_files = stats.suspicious_files.copy()
                result.phase_progress = f"Filesystem: {stats.files_inspected:,} files"
                
                now = time.time()
                if now - last_fs_update >= 0.25:
                    last_fs_update = now
                    self._update_progress(result)
            
            # Distinct depth policy: QUICK targets immediate user folders (depth 4);
            # FULL targets user home + monitored dirs (depth 8).
            scan_depth = 8 if result.scan_type == ScanType.FULL else 4
            stats = self._filesystem_scanner.scan_paths(
                paths,
                progress_callback=progress,
                max_depth=scan_depth,
                cancel_event=cancel_event
            )
            
            # Update final filesystem stats
            result.files_inspected = stats.files_inspected
            result.directories_inspected = stats.directories_inspected
            result.files_skipped = stats.files_skipped
            result.access_denied = stats.access_denied
            result.filesystem_errors = stats.errors
            result.suspicious_files = stats.suspicious_files.copy()
            
            if stats.cancelled:
                log.info("Filesystem scan cancelled")
                return False
            
            if stats.errors > 100:
                log.warning("Filesystem scan had excessive errors: %d", stats.errors)
                return False
            
            log.info("Filesystem scan complete: %d files, %d dirs",
                    stats.files_inspected, stats.directories_inspected)
            return True
            
        except Exception as e:
            log.error("Filesystem scanning failed: %s", e, exc_info=True)
            result.filesystem_errors += 1
            return False
    
    def _scan_processes(self, result: ScanResult, cancel_event=None) -> bool:
        """
        Perform process scanning and extract behavioral features.
        
        Args:
            result: ScanResult to update
            cancel_event: Optional cancellation event
        
        Returns:
            True if successful, False if failed
        """
        try:
            log.info("Process scanning...")
            last_proc_update = 0.0

            def proc_progress(*args, **kwargs):
                nonlocal last_proc_update
                if len(args) == 1 and isinstance(args[0], str):
                    result.phase_progress = args[0]
                elif len(args) >= 2 and isinstance(args[0], (int, float)) and isinstance(args[1], (int, float)):
                    result.processes_analyzed = int(args[0])
                    result.phase_progress = f"Processes: {int(args[0])}/{int(args[1])}"
                elif len(args) == 1 and isinstance(args[0], (int, float)):
                    result.processes_analyzed = int(args[0])
                    result.phase_progress = f"Processes: {int(args[0])}"
                elif "status" in kwargs:
                    result.phase_progress = str(kwargs["status"])
                now = time.time()
                if now - last_proc_update >= 0.2:
                    last_proc_update = now
                    self._update_progress(result)
            
            # Extract features using live scanner
            features = self._process_scanner.scan_system(
                cancel_event=cancel_event,
                progress_callback=proc_progress
            )
            
            if features is None:
                log.error("Process scanning failed")
                return False
            
            # Store features for ML analysis
            result._features = features  # Private attribute for ML use
            
            # Get process scan stats
            stats = self._process_scanner.get_scan_stats()
            result.processes_analyzed = stats["processes_scanned"]
            result.process_errors = stats["errors"]
            
            log.info("Process scan complete: %d processes", result.processes_analyzed)
            return True
            
        except Exception as e:
            log.error("Process scanning failed: %s", e, exc_info=True)
            result.process_errors += 1
            return False
    
    def _run_ml_analysis(self, result: ScanResult) -> bool:
        """
        Run ML threat detection analysis.
        
        **SECURITY-CRITICAL:** This function returns False on ANY failure.
        Caller must NOT classify as SAFE if this returns False.
        
        Args:
            result: ScanResult to update
        
        Returns:
            True if successful, False if failed
        """
        try:
            if not hasattr(result, '_features'):
                log.error("[WARN]️ CRITICAL: No features available for ML analysis")
                result.threat_level = "ANALYSIS_ERROR"
                result.error_message = "Feature extraction failed"
                return False
            
            log.info("ML analysis...")
            
            # Load and run ML model
            from ml.predictor import MLPredictor
            predictor = MLPredictor()
            
            if not predictor.load_model():
                log.error("[WARN]️ CRITICAL: Failed to load ML model")
                result.threat_level = "ANALYSIS_ERROR"
                result.error_message = "ML model loading failed"
                return False
            
            t_inf_0 = time.perf_counter()
            val_res = predictor.predict_with_validation(result._features)
            result.inference_ms = round((time.perf_counter() - t_inf_0) * 1000.0, 2)

            if val_res is None:
                log.error("[WARN]️ CRITICAL: ML prediction failed (returned None)")
                result.threat_level = "ANALYSIS_ERROR"
                result.error_message = "ML prediction returned None"
                return False

            raw_threat_level = val_res["threat_level"]
            probability = val_res["probability"]
            dist_report = val_res.get("distribution", {})

            # Validate ML output
            if raw_threat_level not in ["SAFE", "WARNING", "CRITICAL", "LOW"]:
                log.error("[WARN]️ CRITICAL: ML returned invalid threat_level: %s", raw_threat_level)
                result.threat_level = "ANALYSIS_ERROR"
                result.error_message = f"Invalid ML output: {raw_threat_level}"
                return False

            if not (0.0 <= probability <= 1.0):
                log.error("[WARN]️ CRITICAL: ML returned invalid probability: %.4f", probability)
                result.threat_level = "ANALYSIS_ERROR"
                result.error_message = f"Invalid probability: {probability}"
                return False

            # All validations passed - store preserved probability and check distribution
            result.ml_executed = True
            result.ml_probability = probability
            result.raw_threat_level = raw_threat_level
            result.ood_details = dist_report
            result.ood_detected = bool(dist_report.get("is_ood", False))

            if result.ood_detected:
                result.ml_reliability = "UNRELIABLE_OOD"
                result.threat_level = "UNRELIABLE_OOD"
                result.error_message = str(dist_report.get("summary", "Telemetry outside supported training distribution."))
                log.warning(
                    "[WARN] ML telemetry out-of-distribution: preserved raw score=%.4f (%s); %s",
                    probability,
                    raw_threat_level,
                    result.error_message,
                )
            else:
                result.ml_reliability = "SIMULATED" if result.simulated else "RELIABLE"
                result.threat_level = raw_threat_level
                log.info("[OK] ML analysis complete: %s (%.4f)", raw_threat_level, probability)
            return True
            
        except Exception as e:
            log.error("[WARN]️ CRITICAL: ML analysis exception: %s", e, exc_info=True)
            result.threat_level = "ANALYSIS_ERROR"
            result.error_message = f"ML exception: {str(e)}"
            return False
    
    def _update_progress(self, result: ScanResult) -> None:
        """Update progress callback if set."""
        from utils.scan_instrumentation import kick_watchdog
        kick_watchdog(15)
        if self._progress_callback:
            try:
                self._progress_callback(result)
            except Exception as e:
                log.warning("Progress callback failed: %s", e)
    
    def cancel(self) -> None:
        """Request scan cancellation."""
        log.info("Scan cancellation requested")
        self._cancel_requested = True
        self._cancel_event.set()
        self._filesystem_scanner.cancel()
    
    def get_state(self) -> ScanState:
        """Get current scan state."""
        return self._state


# ── Testing ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import sys
    sys.path.insert(0, '..')
    
    from utils.logging_config import setup_logging
    
    setup_logging()
    
    print("SentinelML V2 — Scan Engine Test")
    print("="*70)
    
    engine = ScanEngine()
    
    def progress(result: ScanResult):
        print(f"\r[{result.state.value.upper()}] Files: {result.files_inspected}, "
              f"Dirs: {result.directories_inspected}, Processes: {result.processes_analyzed}",
              end="", flush=True)
    
    # Test quick scan
    print("\nRunning QUICK scan...")
    result = engine.scan(ScanType.QUICK, progress_callback=progress)
    
    print(f"\n\n[OK] Scan Complete!")
    print(f"   Final State: {result.state.value.upper()}")
    print(f"   Scan Type: {result.scan_type.value}")
    print(f"   Files: {result.files_inspected}")
    print(f"   Directories: {result.directories_inspected}")
    print(f"   Processes: {result.processes_analyzed}")
    print(f"   ML Probability: {result.ml_probability:.4f}")
    print(f"   Threat Level: {result.threat_level}")
    print(f"   Elapsed: {result.elapsed_seconds:.2f}s")
    print(f"   Successful: {result.was_successful()}")
    
    if result.suspicious_files:
        print(f"\n   Suspicious files: {len(result.suspicious_files)}")
        for f in result.suspicious_files[:5]:
            print(f"      - {f}")
