"""
SentinelML V2 — Tiny Stall Watchdog
====================================
Stall watchdog enabled ONLY when SENTINELML_DEBUG=1 is set.
OFF by default for zero overhead in normal and frozen runs.
"""

import os
import faulthandler
from pathlib import Path
from utils.paths import get_logs_dir

IS_DEBUG = (os.environ.get("SENTINELML_DEBUG", "0") == "1" or os.environ.get("SENTINELML_WATCHDOG", "0") == "1")
_watchdog_file = None


def start_watchdog(timeout_sec: int = 15) -> None:
    """Start stall watchdog if SENTINELML_DEBUG=1 is enabled."""
    global _watchdog_file
    if not IS_DEBUG:
        return
    try:
        dump_p = get_logs_dir() / "faulthandler_dump.txt"
        dump_p.parent.mkdir(parents=True, exist_ok=True)
        _watchdog_file = open(dump_p, "a", encoding="utf-8")
        faulthandler.dump_traceback_later(timeout_sec, repeat=True, file=_watchdog_file)
    except Exception:
        pass


def kick_watchdog(timeout_sec: int = 15) -> None:
    """Reset stall watchdog timer if active."""
    global _watchdog_file
    if not IS_DEBUG or not _watchdog_file:
        return
    try:
        faulthandler.dump_traceback_later(timeout_sec, repeat=True, file=_watchdog_file)
    except Exception:
        pass


def stop_watchdog() -> None:
    """Cancel stall watchdog."""
    global _watchdog_file
    if not IS_DEBUG:
        return
    try:
        faulthandler.cancel_dump_traceback_later()
        if _watchdog_file:
            try:
                _watchdog_file.flush()
                _watchdog_file.close()
            except Exception:
                pass
            _watchdog_file = None
    except Exception:
        pass
