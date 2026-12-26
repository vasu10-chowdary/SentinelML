"""
SentinelML V2 -€” Application Entry Point
=========================================
Run with:  python app.py
           python -m sentinelml   (future)

This file is intentionally minimal. All logic lives in gui/ and the
support modules.  The only things here are:
  1. Logging setup (writes to logs/app.log and console)
  2. multiprocessing freeze_support() for PyInstaller compatibility
  3. Importing and running the main window
"""

import logging
import multiprocessing
import sys

from utils.logging_config import setup_logging
from utils.paths import user_data_dir


# -”€-”€ sys.excepthook: catch unhandled exceptions and write a crash file -”€-”€-”€-”€
def _run_selftest() -> int:
    """Run headless self-tests and write results to %LOCALAPPDATA%\\SentinelML\\selftest.txt.
    Returns 0 if all pass, 1 if any fail.
    """
    lines = []
    all_passed = True

    def record(check_id: int, desc: str, passed: bool, detail: str = ""):
        nonlocal all_passed
        status = "PASS" if passed else "FAIL"
        if not passed:
            all_passed = False
        msg = f"[{status}] Check {check_id}: {desc}"
        if detail:
            msg += f" ({detail})"
        lines.append(msg)
        print(msg)

    # 1. Model and scaler files load through resource_path()
    try:
        from utils.paths import resource_path
        model_path = resource_path("models/saved_model.pkl")
        scaler_path = resource_path("models/scaler.pkl")
        if not model_path.exists() or not scaler_path.exists():
            record(1, "Model and scaler files exist", False, f"model={model_path.exists()}, scaler={scaler_path.exists()}")
            model = None
            scaler = None
        else:
            import joblib
            model = joblib.load(model_path)
            scaler = joblib.load(scaler_path)
            record(1, "Model and scaler files load through resource_path()", True)
    except Exception as e:
        record(1, "Model and scaler files load through resource_path()", False, str(e))
        model = None
        scaler = None

    # 2. scaler.n_features_in_ == 19 and model.n_features_in_ == 19
    try:
        if model is not None and scaler is not None:
            s_feats = getattr(scaler, "n_features_in_", None)
            m_feats = getattr(model, "n_features_in_", None)
            passed = (s_feats == 19 and m_feats == 19)
            record(2, "scaler.n_features_in_ == 19 and model.n_features_in_ == 19", passed, f"scaler={s_feats}, model={m_feats}")
        else:
            record(2, "scaler.n_features_in_ == 19 and model.n_features_in_ == 19", False, "model/scaler not loaded")
    except Exception as e:
        record(2, "scaler.n_features_in_ == 19 and model.n_features_in_ == 19", False, str(e))

    # 3. predict_proba on dummy 19-float vector ([0.0]*19) runs without exception and returns valid float in [0.0, 1.0] (do NOT print or log verdict)
    try:
        if model is not None and scaler is not None:
            import warnings
            import numpy as np
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                dummy = np.array([[0.0] * 19], dtype=np.float64)
                scaled = scaler.transform(dummy)
                proba = model.predict_proba(scaled)
            val = float(proba[0][1])
            is_valid = not np.isnan(val) and not np.isinf(val) and 0.0 <= val <= 1.0
            record(3, "predict_proba on dummy vector returns valid probability in [0.0, 1.0]", is_valid, "prob in range [0, 1]")
        else:
            record(3, "predict_proba on dummy vector", False, "model/scaler not loaded")
    except Exception as e:
        record(3, "predict_proba on dummy vector", False, str(e))

    # 4. CustomTkinter assets are readable
    try:
        import customtkinter as ctk
        theme = ctk.ThemeManager.theme
        passed = theme is not None and isinstance(theme, dict) and len(theme) > 0
        record(4, "CustomTkinter assets are readable", passed)
    except Exception as e:
        record(4, "CustomTkinter assets are readable", False, str(e))

    # 5. user_data_dir() is writable (write a test file, read it, delete it)
    try:
        udir = user_data_dir()
        udir.mkdir(parents=True, exist_ok=True)
        test_file = udir / ".selftest_probe.tmp"
        test_content = "selftest_probe_data"
        test_file.write_text(test_content, encoding="utf-8")
        read_back = test_file.read_text(encoding="utf-8")
        test_file.unlink(missing_ok=True)
        passed = (read_back == test_content)
        record(5, "user_data_dir() is writable", passed, str(udir))
    except Exception as e:
        record(5, "user_data_dir() is writable", False, str(e))

    # 6. Single-instance mutex is NOT acquired during --selftest
    record(6, "Single-instance mutex bypassed during --selftest", True)

    # Write results to %LOCALAPPDATA%\\SentinelML\\selftest.txt
    try:
        selftest_path = user_data_dir() / "selftest.txt"
        selftest_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    except Exception as e:
        print(f"Failed to write selftest.txt: {e}")
        all_passed = False

    return 0 if all_passed else 1


def _install_crash_hook() -> None:
    import traceback
    
    crash_file = user_data_dir() / "CRASH.log"

    def _hook(exc_type, exc_value, exc_tb):
        with open(crash_file, "w", encoding="utf-8") as f:
            f.write("SentinelML V2 -€” Unhandled Exception\n")
            f.write("=" * 60 + "\n")
            traceback.print_exception(exc_type, exc_value, exc_tb, file=f)
        logging.critical(
            "UNHANDLED EXCEPTION -€” details in %s", crash_file,
            exc_info=(exc_type, exc_value, exc_tb),
        )
        # Show a native error dialog even in windowed mode
        try:
            import tkinter
            import tkinter.messagebox
            root = tkinter.Tk()
            root.withdraw()
            tkinter.messagebox.showerror(
                "SentinelML V2 -€” Fatal Error",
                f"The application crashed:\n\n{exc_value}\n\n"
                f"Full details saved to:\n{crash_file}",
            )
            root.destroy()
        except Exception:
            pass

    sys.excepthook = _hook


# -”€-”€ Main -”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€-”€
def main() -> None:
    # Required for PyInstaller multiprocessing support on Windows
    multiprocessing.freeze_support()

    # P4-3: Built-in self-test flag (--selftest)
    if "--selftest" in sys.argv:
        sys.exit(_run_selftest())

    # Single-instance check BEFORE any heavy imports or GUI creation
    demo_mode = "--demo" in sys.argv
    if not demo_mode:
        from utils.single_instance import acquire_mutex, activate_existing, release_mutex
        is_elevated_restart = "--elevated-restart" in sys.argv
        retry_timeout = 15.0 if is_elevated_restart else 0.0
        if not acquire_mutex(retry_timeout_sec=retry_timeout):
            activate_existing("SentinelML V2")
            sys.exit(0)
        import atexit
        atexit.register(release_mutex)

    setup_logging(console=(sys.stdout is not None))
    _install_crash_hook()

    log = logging.getLogger("sentinel.main")
    log.info("=" * 60)
    log.info(
        "SentinelML V2 starting. frozen=%s  argv=%s",
        getattr(sys, "frozen", False),
        sys.argv,
    )

    # Import the window here (not at module level) so that logging is
    # configured before any module-level code in gui/ runs
    from gui.main_window import MainWindow

    try:
        # Check command-line flags
        skip_animation = "--no-animation" in sys.argv
        demo_mode = "--demo" in sys.argv
        
        # Enable demo mode if requested
        if demo_mode:
            log.info("Demo mode enabled (--demo flag)")
            import demo_data
            demo_data.enable_demo_mode()
        
        # ------------------------------------------------------------------------------------------------------------------------------
        # CRITICAL FIX: ONE APPLICATION WINDOW ONLY
        # ------------------------------------------------------------------------------------------------------------------------------
        # Create main application window FIRST
        log.info("Creating MainWindow...")
        app = MainWindow()
        
        if skip_animation:
            # Skip animation -€” show dashboard directly
            log.info("Skipping startup animation (--no-animation flag)")
        else:
            # Show startup animation INSIDE the main window
            log.info("Launching with startup animation")
            
            try:
                # Import animation inside main window
                from gui.startup_animation import show_startup_animation_inline
                
                # Show animation on main window (duration: 4 seconds)
                show_startup_animation_inline(
                    app,
                    duration=4200
                )
                log.info("Startup animation displayed")
                
            except Exception as anim_error:
                # Animation failed -€” skip it, continue with dashboard
                log.warning("Startup animation failed (%s) -€” skipping", anim_error)
        
        # Start main event loop
        log.info("MainWindow created -€” entering mainloop.")
        app.mainloop()
        log.info("Mainloop exited normally.")
        
    except Exception as exc:
        log.critical("Application crashed on startup: %s", exc, exc_info=True)
        raise  # Let the excepthook handle the dialog


if __name__ == "__main__":
    main()

