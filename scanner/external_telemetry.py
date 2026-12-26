"""
SentinelML V2 — Isolated External Test Telemetry Interface
===========================================================
Reads and cleans up synthetic telemetry emitted by the standalone external
simulator (`demo/fake_ransomware.py`).

Safety & staleness guarantees:
- Only reads from `%LOCALAPPDATA%/SentinelML/external_telemetry.json`.
- Requires `simulated == True` and exactly 19 numeric feature values.
- Automatically deletes stale files (expired TTL or dead simulator PID) so
  SentinelML seamlessly reverts to normal live host scanning once stopped.
"""

import json
import logging
import time
from typing import Dict, Optional

import psutil

from utils.paths import get_external_telemetry_path

log = logging.getLogger("sentinel.scanner.external_telemetry")


def clear_external_telemetry() -> bool:
    """Remove any external simulator telemetry file if present."""
    path = get_external_telemetry_path()
    try:
        if path.exists():
            path.unlink(missing_ok=True)
            log.info("Cleared external simulator telemetry: %s", path)
            return True
    except Exception as e:
        log.warning("Failed to clear external telemetry %s: %s", path, e)
    return False


def read_active_external_telemetry() -> Optional[Dict[str, object]]:
    """Return active external simulator telemetry payload, or None if absent/stale."""
    path = get_external_telemetry_path()
    if not path.exists():
        return None

    try:
        raw = path.read_text(encoding="utf-8")
        data = json.loads(raw)
    except Exception as e:
        log.warning("Corrupt external telemetry file (%s); clearing.", e)
        clear_external_telemetry()
        return None

    if not isinstance(data, dict) or data.get("simulated") is not True:
        log.warning("Invalid external telemetry payload; clearing.")
        clear_external_telemetry()
        return None

    features = data.get("features")
    if not isinstance(features, list) or len(features) != 19:
        log.warning("External telemetry feature count mismatch; clearing.")
        clear_external_telemetry()
        return None

    try:
        expires_at = float(data.get("expires_at", 0.0))
    except (TypeError, ValueError):
        expires_at = 0.0

    if time.time() > expires_at:
        log.info("External telemetry TTL expired; auto-clearing stale telemetry.")
        clear_external_telemetry()
        return None

    pid = data.get("pid")
    if isinstance(pid, int) and pid > 0:
        try:
            if not psutil.pid_exists(pid):
                log.info("External simulator PID %d no longer active; auto-clearing.", pid)
                clear_external_telemetry()
                return None
        except Exception:
            pass

    return data
