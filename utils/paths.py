"""
SentinelML V2 — Path Management
=================================
Robust path resolution for both development and packaged execution.

Path Types:
-----------
1. APPLICATION RESOURCES (read-only)
   - models/
   - bundled assets (icons, etc.)
   - code files
   Resolved via resource_path(rel_path)

2. USER DATA (read-write)
   - logs/
   - alerts/
   - reports/
   - configuration (.sentinelml_v2.json)
   Resolved via user_data_dir() -> %LOCALAPPDATA%\\SentinelML
"""

import logging
import os
import shutil
import sys
from pathlib import Path
from typing import Union

log = logging.getLogger("sentinel.paths")

_MIGRATION_DONE = False


def resource_path(rel_path: Union[str, Path] = "") -> Path:
    """
    Get the absolute path to a read-only bundled resource.
    
    When frozen (PyInstaller):
        Resolves relative to sys._MEIPASS (or sys.executable parent as fallback).
    When unfrozen (Python script):
        Resolves relative to project root (parent directory of utils/).
        
    Args:
        rel_path: Relative path to resource (e.g., 'models/saved_model.pkl')
        
    Returns:
        Path to resource
    """
    if getattr(sys, "frozen", False):
        if hasattr(sys, "_MEIPASS"):
            base = Path(sys._MEIPASS)
        else:
            base = Path(sys.executable).parent
    else:
        # __file__ is utils/paths.py -> parent.parent is project root
        base = Path(__file__).parent.parent

    if rel_path:
        return base / rel_path
    return base


def user_data_dir() -> Path:
    """
    Get the user data directory (%LOCALAPPDATA%\\SentinelML) in both dev and frozen mode.
    Creates directory if missing. Performs one-time non-destructive migration of dev data.
    
    Returns:
        Path to user data directory
    """
    global _MIGRATION_DONE
    localappdata = os.environ.get("LOCALAPPDATA", "")
    if localappdata:
        data_dir = Path(localappdata) / "SentinelML"
    else:
        data_dir = Path.home() / "AppData" / "Local" / "SentinelML"

    data_dir.mkdir(parents=True, exist_ok=True)

    if not _MIGRATION_DONE:
        _migrate_dev_data_if_needed(data_dir)
        _MIGRATION_DONE = True

    return data_dir


def _migrate_dev_data_if_needed(target_dir: Path) -> None:
    """
    One-time, non-destructive migration: copy (never move or delete) existing dev-mode
    data files from project directory to target_dir if the destination does not already exist.
    """
    try:
        project_root = Path(__file__).parent.parent
        # Avoid migrating onto self if project root happens to be target_dir
        if project_root.resolve() == target_dir.resolve():
            return

        # 1. Config file
        src_cfg = project_root / ".sentinelml_v2.json"
        dest_cfg = target_dir / ".sentinelml_v2.json"
        if src_cfg.is_file() and not dest_cfg.exists():
            shutil.copy2(src_cfg, dest_cfg)
            log.info("Migrated dev config: %s -> %s", src_cfg, dest_cfg)

        # 2. Alerts file
        src_alerts = project_root / "alerts" / "alerts.json"
        dest_alerts_dir = target_dir / "alerts"
        dest_alerts_dir.mkdir(parents=True, exist_ok=True)
        dest_alerts = dest_alerts_dir / "alerts.json"
        if src_alerts.is_file() and not dest_alerts.exists():
            shutil.copy2(src_alerts, dest_alerts)
            log.info("Migrated dev alerts: %s -> %s", src_alerts, dest_alerts)

        # 3. Logs
        src_logs_dir = project_root / "logs"
        if src_logs_dir.is_dir():
            dest_logs_dir = target_dir / "logs"
            dest_logs_dir.mkdir(parents=True, exist_ok=True)
            for log_file in src_logs_dir.glob("*.log*"):
                dest_log = dest_logs_dir / log_file.name
                if not dest_log.exists():
                    shutil.copy2(log_file, dest_log)
                    log.info("Migrated dev log: %s -> %s", log_file, dest_log)

        # 4. Reports
        src_reports_dir = project_root / "reports"
        if src_reports_dir.is_dir():
            dest_reports_dir = target_dir / "reports"
            dest_reports_dir.mkdir(parents=True, exist_ok=True)
            for r_file in src_reports_dir.glob("*.json"):
                dest_report = dest_reports_dir / r_file.name
                if not dest_report.exists():
                    shutil.copy2(r_file, dest_report)
                    log.info("Migrated dev report: %s -> %s", r_file, dest_report)

    except Exception as e:
        log.warning("Dev data migration encountered non-fatal error: %s", e)


# ── Backward-compatible thin wrappers ──────────────────────────────────────

def get_application_root() -> Path:
    """Thin wrapper around resource_path()."""
    return resource_path()


def get_user_data_root() -> Path:
    """Thin wrapper around user_data_dir()."""
    return user_data_dir()


def get_logs_dir() -> Path:
    """Get logs directory under user_data_dir() (creates if missing)."""
    logs_dir = user_data_dir() / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    return logs_dir


def get_alerts_dir() -> Path:
    """Get alerts directory under user_data_dir() (creates if missing)."""
    alerts_dir = user_data_dir() / "alerts"
    alerts_dir.mkdir(parents=True, exist_ok=True)
    return alerts_dir


def get_reports_dir() -> Path:
    """Get reports directory under user_data_dir() (creates if missing)."""
    reports_dir = user_data_dir() / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    return reports_dir


def get_models_dir() -> Path:
    """Get models directory (read-only resources)."""
    return resource_path("models")


def get_config_path() -> Path:
    """Get configuration file path under user_data_dir()."""
    return user_data_dir() / ".sentinelml_v2.json"


def get_external_telemetry_path() -> Path:
    """Get isolated external simulator telemetry path under user_data_dir()."""
    return user_data_dir() / "external_telemetry.json"
