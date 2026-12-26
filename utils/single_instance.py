"""
SentinelML V2 — Single Instance Management
===========================================
Ensures only one instance of SentinelML runs at a time using a named Windows mutex.
If a second instance is launched, it restores/focuses the existing instance window
and exits cleanly.
"""

import ctypes
import logging
import time
from ctypes import wintypes
from typing import Optional

log = logging.getLogger("sentinel.single_instance")

_MUTEX_HANDLE = None
DEFAULT_MUTEX_NAME = "Local\\SentinelML_V2_SingleInstance"


def acquire_mutex(mutex_name: str = DEFAULT_MUTEX_NAME, retry_timeout_sec: float = 0.0) -> bool:
    """
    Attempt to acquire a named Windows mutex.
    
    Args:
        mutex_name: Name of the named mutex.
        retry_timeout_sec: Max seconds to retry (used with --elevated-restart to wait
                           for the previous un-elevated instance to cleanly release).

    Returns:
        True if this is the primary instance (mutex acquired).
        False if another instance is already running (ERROR_ALREADY_EXISTS or ERROR_ACCESS_DENIED).
    """
    global _MUTEX_HANDLE
    ERROR_ACCESS_DENIED = 5
    ERROR_ALREADY_EXISTS = 183

    try:
        kernel32 = ctypes.windll.kernel32
        kernel32.CreateMutexW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
        kernel32.CreateMutexW.restype = wintypes.HANDLE

        start_time = time.time()
        while True:
            handle = kernel32.CreateMutexW(None, True, mutex_name)
            last_error = kernel32.GetLastError()

            if last_error == ERROR_ACCESS_DENIED:
                # Mutex exists and is owned by a different integrity process
                log.warning("Mutex access denied (code %d) — already running (probably elevated).", last_error)
                if handle:
                    kernel32.CloseHandle(handle)
                return False

            if last_error == ERROR_ALREADY_EXISTS:
                if handle:
                    kernel32.CloseHandle(handle)

                elapsed = time.time() - start_time
                if elapsed < retry_timeout_sec:
                    time.sleep(0.25)
                    continue

                log.warning("Another instance of SentinelML is already running (mutex: %s)", mutex_name)
                return False

            if not handle:
                log.warning("CreateMutexW returned NULL, last_error=%d", last_error)
                return True

            _MUTEX_HANDLE = handle
            log.info("Single instance mutex acquired: %s", mutex_name)
            return True

    except Exception as e:
        log.warning("Failed to create single instance mutex: %s", e)
        return True


def activate_existing(window_title: str = "SentinelML V2") -> None:
    """
    Bring the existing application window to the foreground, or show a native message box.
    """
    activated = False
    try:
        user32 = ctypes.windll.user32
        hwnd = user32.FindWindowW(None, window_title)
        if hwnd:
            SW_RESTORE = 9
            user32.ShowWindow(hwnd, SW_RESTORE)
            res = user32.SetForegroundWindow(hwnd)
            if res:
                log.info("Restored and focused existing window (hwnd=0x%x)", hwnd)
                activated = True
            else:
                log.warning("SetForegroundWindow returned 0 (activation blocked across elevation boundary)")
    except Exception as e:
        log.warning("Could not focus existing window: %s", e)

    if not activated:
        try:
            user32 = ctypes.windll.user32
            user32.MessageBoxW(
                0,
                "SentinelML is already running.",
                "SentinelML",
                0x40  # MB_OK | MB_ICONINFORMATION
            )
        except Exception:
            pass


def release_mutex() -> None:
    """Release and close the single-instance mutex handle on application exit."""
    global _MUTEX_HANDLE
    if _MUTEX_HANDLE:
        try:
            kernel32 = ctypes.windll.kernel32
            kernel32.ReleaseMutex(_MUTEX_HANDLE)
            kernel32.CloseHandle(_MUTEX_HANDLE)
            log.info("Single instance mutex released.")
        except Exception as e:
            log.warning("Error releasing mutex: %s", e)
        _MUTEX_HANDLE = None
