"""
SentinelML V2 — Evidence-Based Live Behavioural Assessor
=========================================================
Evaluates verified live host observations independently from the 19-feature
ML classifier, while strictly distinguishing actual security evidence from
non-conclusive heuristic proxy estimates.

Design rules:
- Never treat ordinary process counts, normal Windows crypto DLL usage,
  high thread counts, or total kernel handle counts as ransomware evidence.
- Never claim a host is guaranteed safe.
- If checks are insufficient or blind, return "Inconclusive.".
- Only return "No suspicious indicators observed." when sufficient live checks
  completed with zero active suspicious observations.
"""

from __future__ import annotations

import time
from typing import Any, Dict, List


BEHAVIORAL_VERDICT_NONE = "No suspicious indicators observed."
BEHAVIORAL_VERDICT_SUSPICIOUS = "Suspicious behavioural indicators observed."
BEHAVIORAL_VERDICT_HIGH_RISK = "High-risk behavioural indicators observed."
BEHAVIORAL_VERDICT_INCONCLUSIVE = "Inconclusive."


def assess_live_behavior(
    *,
    scan_type: str,
    filesystem_completed: bool,
    process_completed: bool,
    ml_completed: bool = True,
    files_inspected: int,
    processes_analyzed: int,
    fs_errors: int,
    visibility: Dict[str, Any],
    fs_observations: Dict[str, Any],
    live_observations: Dict[str, Any],
    feature_values: Dict[str, float] | None = None,
    now_ts: float | None = None,
) -> Dict[str, Any]:
    """Produce an independent, evidence-based behavioural security assessment."""
    now = now_ts if now_ts is not None else time.time()
    recent_cutoff = now - 86400.0  # 24 hours distinguishes active activity from dormant artifacts

    vis = visibility or {}
    is_admin = bool(vis.get("is_admin", False))
    inspected_procs = int(vis.get("inspected", 0) or 0)
    denied_procs = int(vis.get("denied", 0) or 0)
    total_procs = int(vis.get("total", processes_analyzed) or processes_analyzed or 0)
    denied_ratio = float(vis.get("denied_ratio", 0.0) or 0.0)

    # Track completed independent security checks
    is_process_only = (scan_type.lower() == "process")
    checks_total = 4 if is_process_only else 5
    checks_completed = 0
    insufficiency_reasons: List[str] = []

    if not is_process_only:
        if filesystem_completed and files_inspected > 0 and fs_errors <= 100:
            checks_completed += 1
        else:
            insufficiency_reasons.append("Filesystem traversal incomplete or yielded zero inspected files.")

    if process_completed and processes_analyzed > 0:
        checks_completed += 1
    else:
        insufficiency_reasons.append("Process enumeration incomplete or returned zero processes.")

    entropy_sampled = int(live_observations.get("entropy_sampled", 0) or 0)
    if entropy_sampled >= 5 or (is_process_only and process_completed):
        checks_completed += 1
    else:
        insufficiency_reasons.append("Insufficient readable user files sampled for entropy verification.")

    defender_checked = int(live_observations.get("defender_checked", 0) or 0)
    if defender_checked >= 1:
        checks_completed += 1
    else:
        insufficiency_reasons.append("Windows security service status could not be queried.")

    if total_procs > 0 and inspected_procs >= 20 and denied_ratio < 0.85:
        checks_completed += 1
    else:
        insufficiency_reasons.append(
            f"Process visibility too limited ({inspected_procs}/{total_procs} inspected, denied_ratio={denied_ratio:.0%})."
        )

    if not ml_completed:
        insufficiency_reasons.append("Scan did not complete all analysis phases (ML phase failed or incomplete).")

    # ── Verified Live Observations ─────────────────────────────────────────
    verified_observations: List[Dict[str, Any]] = []
    active_high_signals = 0
    active_moderate_signals = 0

    # 1. Verified destructive shadow-copy / recovery tampering commands
    verified_vss_cmds = list(live_observations.get("verified_vss_commands", []) or [])
    if verified_vss_cmds:
        active_high_signals += len(verified_vss_cmds)
        samples = "; ".join(f"{c.get('name')} (PID {c.get('pid')}): {c.get('cmdline')}" for c in verified_vss_cmds[:3])
        verified_observations.append({
            "category": "process",
            "severity": "high",
            "label": "Verified backup / shadow-copy destruction command",
            "detail": samples,
            "count": len(verified_vss_cmds),
        })

    # 2. Windows Defender & security service health
    defender_tampered = list(live_observations.get("defender_tampered", []) or [])
    defender_states = dict(live_observations.get("defender_service_states", {}) or {})
    if defender_tampered:
        active_moderate_signals += 1
        verified_observations.append({
            "category": "service",
            "severity": "warning",
            "label": "Security service not running or missing",
            "detail": ", ".join(defender_tampered),
            "count": len(defender_tampered),
        })
    elif defender_checked > 0:
        state_summary = ", ".join(f"{k}={v}" for k, v in sorted(defender_states.items()))
        verified_observations.append({
            "category": "service",
            "severity": "info",
            "label": "Security services verified active",
            "detail": state_summary,
            "count": defender_checked,
        })

    # 3. Ransomware-extension files (partition recent <= 24h vs older dormant files)
    ransom_ext_entries = list(fs_observations.get("ransomware_ext_files", []) or [])
    recent_ext = [(p, m) for p, m in ransom_ext_entries if m >= recent_cutoff]
    older_ext = [(p, m) for p, m in ransom_ext_entries if m < recent_cutoff]

    if recent_ext:
        active_high_signals += 1
        verified_observations.append({
            "category": "filesystem",
            "severity": "high",
            "label": "Recently modified files with ransomware extensions (<24h)",
            "detail": f"{len(recent_ext)} file(s), e.g. {recent_ext[0][0]}",
            "count": len(recent_ext),
        })
    if older_ext:
        latest_m = max(m for _, m in older_ext)
        latest_str = time.strftime("%Y-%m-%d %H:%M", time.localtime(latest_m))
        verified_observations.append({
            "category": "filesystem",
            "severity": "notice",
            "label": "Dormant/historical files with ransomware-style extensions (>24h old)",
            "detail": f"{len(older_ext)} older file(s), latest modified {latest_str} (e.g. {older_ext[0][0]}) — no recent modification activity observed",
            "count": len(older_ext),
        })

    # 4. Explicit recent ransom notes
    ransom_notes = list(fs_observations.get("ransom_note_files", []) or [])
    if ransom_notes:
        active_high_signals += 1
        verified_observations.append({
            "category": "filesystem",
            "severity": "high",
            "label": "Recently modified ransom-note filename indicator (<1h)",
            "detail": f"{len(ransom_notes)} file(s), e.g. {ransom_notes[0]}",
            "count": len(ransom_notes),
        })

    # 5. Verified bulk high-entropy user files (non-benign extensions)
    avg_ent = float(live_observations.get("avg_entropy", 0.0) or 0.0)
    max_ent = float(live_observations.get("max_entropy", 0.0) or 0.0)
    high_ent = int(live_observations.get("high_entropy_count", 0) or 0)
    if entropy_sampled >= 20 and high_ent >= 10 and avg_ent >= 6.8:
        active_high_signals += 1
        verified_observations.append({
            "category": "entropy",
            "severity": "high",
            "label": "Bulk high-entropy user file pattern detected",
            "detail": f"{high_ent}/{entropy_sampled} sampled non-archive files >7.0 bits/byte (avg={avg_ent:.2f}, max={max_ent:.2f})",
            "count": high_ent,
        })
    elif entropy_sampled > 0:
        verified_observations.append({
            "category": "entropy",
            "severity": "info",
            "label": "User file entropy within expected bounds",
            "detail": f"Sampled {entropy_sampled} readable files: avg={avg_ent:.2f}, max={max_ent:.2f}, >7.0 count={high_ent}",
            "count": entropy_sampled,
        })

    # 6. Verified processes executing directly from suspicious Temp/Public paths (excluding Microsoft Defender)
    untrusted_temp = list(live_observations.get("non_defender_temp_procs", []) or [])
    if untrusted_temp:
        # Isolated temp executables happen with installers/updaters; escalate only if corroborated or many
        if active_high_signals > 0 or active_moderate_signals > 0:
            active_moderate_signals += 1
        verified_observations.append({
            "category": "process",
            "severity": "notice" if (active_high_signals == 0 and active_moderate_signals == 0) else "warning",
            "label": "Process running from user Temp/Public directory",
            "detail": ", ".join(f"{p.get('name')} ({p.get('exe')})" for p in untrusted_temp[:3]),
            "count": len(untrusted_temp),
        })

    # 7. Ordinary executables/scripts inventory on disk (informational context only)
    ordinary_bins = int(fs_observations.get("ordinary_script_exe_count", 0) or 0)
    if ordinary_bins > 0:
        verified_observations.append({
            "category": "filesystem",
            "severity": "info",
            "label": "Routine user scripts/executables ignored as ransomware evidence",
            "detail": f"{ordinary_bins:,} standard .exe/.bat/.cmd/.ps1/.vbs/.scr files in user directories",
            "count": ordinary_bins,
        })

    # 8. Active network snapshot (verified context only)
    net_conns = int(live_observations.get("network_connections", 0) or 0)
    ext_ips = int(live_observations.get("external_ips", 0) or 0)
    verified_observations.append({
        "category": "network",
        "severity": "info",
        "label": "Active IPv4/IPv6 network socket snapshot",
        "detail": f"{net_conns} connections across {ext_ips} non-private endpoints (normal telemetry context)",
        "count": net_conns,
    })

    # ── Heuristic Proxy Estimates (Explicitly Marked Non-Conclusive) ──────
    fv = feature_values or {}
    heuristic_estimates: List[Dict[str, Any]] = [
        {
            "name": "total_processes",
            "value": fv.get("total_processes", float(processes_analyzed)),
            "note": "Ordinary OS/desktop process count; NOT ransomware evidence.",
        },
        {
            "name": "crypto_dll_count",
            "value": fv.get("crypto_dll_count", 0.0),
            "note": "Normal Windows UI/runtime libraries (bcrypt/advapi32/crypt32); NOT ransomware evidence.",
        },
        {
            "name": "file_handle_count",
            "value": fv.get("file_handle_count", 0.0),
            "note": "Heuristic proxy summing all Windows kernel handles via psutil.num_handles(); NOT file encryption I/O.",
        },
        {
            "name": "suspicious_mutex_count / suspicious_thread_count",
            "value": f"{fv.get('suspicious_mutex_count', 0.0):.0f} / {fv.get('suspicious_thread_count', 0.0):.0f}",
            "note": "Thread-pool heuristic (>50 / >100 threads from browsers/IDEs); NOT actual mutex or malicious thread inspection.",
        },
        {
            "name": "malfind_injection_count",
            "value": fv.get("malfind_injection_count", 0.0),
            "note": "Heuristic proxy counting processes with inaccessible exe path (often protected SYSTEM/service processes).",
        },
        {
            "name": "unsigned_module_count",
            "value": fv.get("unsigned_module_count", 0.0),
            "note": "Legacy ML path-fragment proxy (includes Microsoft Defender binaries in ProgramData); not WinVerifyTrust signature verification.",
        },
    ]

    # ── Final Verdict Logic (Never guarantees safety) ─────────────────────
    sufficient_evidence = (len(insufficiency_reasons) == 0)

    if active_high_signals >= 2 or (active_high_signals >= 1 and active_moderate_signals >= 1):
        status_code = "HIGH_RISK"
        verdict = BEHAVIORAL_VERDICT_HIGH_RISK
        summary = (
            f"Verified {active_high_signals} high-risk and {active_moderate_signals} supporting "
            f"behavioural indicator(s) on the live host."
        )
    elif active_high_signals >= 1 or active_moderate_signals >= 1:
        status_code = "SUSPICIOUS"
        verdict = BEHAVIORAL_VERDICT_SUSPICIOUS
        summary = (
            f"Verified {active_high_signals + active_moderate_signals} live behavioural indicator(s) "
            f"warranting review."
        )
    elif not sufficient_evidence:
        status_code = "INCONCLUSIVE"
        verdict = BEHAVIORAL_VERDICT_INCONCLUSIVE
        summary = "Insufficient verified telemetry to determine live host behaviour: " + " ".join(insufficiency_reasons[:2])
    else:
        status_code = "NO_INDICATORS"
        verdict = BEHAVIORAL_VERDICT_NONE
        summary = (
            f"Completed {checks_completed}/{checks_total} live security checks "
            f"({files_inspected:,} files, {inspected_procs}/{total_procs} processes deeply inspected, "
            f"{entropy_sampled} entropy samples, {defender_checked} security services); no active ransomware indicators detected."
        )

    if is_admin:
        caveat = (
            "Administrator scan covers user-space processes and monitored paths; "
            "kernel drivers and unmounted volumes are excluded. Not a guarantee that the system is safe."
        )
    else:
        caveat = (
            f"Standard-user visibility: {denied_procs} of {total_procs} privileged/system processes could not have memory/handles inspected. "
            "Not a guarantee that the system is safe."
        )

    return {
        "verdict": verdict,
        "status_code": status_code,
        "summary": summary,
        "checks_completed": checks_completed,
        "checks_total": checks_total,
        "sufficient_evidence": sufficient_evidence,
        "insufficiency_reasons": insufficiency_reasons,
        "verified_observations": verified_observations,
        "heuristic_estimates": heuristic_estimates,
        "caveat": caveat,
    }
