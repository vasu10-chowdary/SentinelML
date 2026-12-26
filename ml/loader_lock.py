"""Shared serialization lock and pre-importer for scikit-learn / joblib.

Prevents CPython _ModuleLock circular import deadlocks (_DeadlockError)
when multiple threads (e.g. startup MLPreloadWorker and EmpiricalPredictor)
attempt to unpickle scikit-learn models concurrently before sklearn submodules
have finished initializing.
"""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any

import joblib

sklearn_load_lock = threading.RLock()
_sklearn_imported = False


def ensure_sklearn_imported() -> None:
    """Import required sklearn modules top-down once under the global lock."""
    global _sklearn_imported
    with sklearn_load_lock:
        if _sklearn_imported:
            return
        import sklearn.tree  # noqa: F401
        import sklearn.preprocessing._data  # noqa: F401
        import sklearn.ensemble  # noqa: F401
        import sklearn.ensemble._forest  # noqa: F401
        import sklearn.ensemble._gb  # noqa: F401
        import sklearn.linear_model  # noqa: F401
        _sklearn_imported = True


def safe_joblib_load(path: str | Path) -> Any:
    """Serialize scikit-learn unpickling across all threads cleanly."""
    with sklearn_load_lock:
        ensure_sklearn_imported()
        return joblib.load(path)
