"""
SentinelML V2 - Settings page
================================
User preferences: permissions toggles, startup behaviour, theme,
and an About section.  Phase 1: all toggles are wired to config.py.
"""

import customtkinter as ctk
import config as cfg
from constants import COLOURS as C


class SettingsPage(ctk.CTkFrame):
    """Settings / preferences page."""

    def __init__(self, master, config: dict, **kwargs):
        super().__init__(master, fg_color=C["bg"], **kwargs)
        self._config = config
        self._build()

    # -- Build -------------------------------------------------------------
    def _build(self) -> None:
        self.grid_columnconfigure(0, weight=1)

        # -- Header -------------------------------------------------------
        hdr = ctk.CTkFrame(self, fg_color="transparent")
        hdr.grid(row=0, column=0, sticky="ew", padx=32, pady=(28, 0))
        ctk.CTkLabel(
            hdr, text="Settings",
            font=ctk.CTkFont(size=26, weight="bold"),
            text_color=C["white"],
        ).pack(side="left")
        ctk.CTkLabel(
            hdr, text="Preferences & permissions",
            font=ctk.CTkFont(size=13),
            text_color=C["muted"],
        ).pack(side="left", padx=(14, 0), pady=(6, 0))

        # -- Scrollable content --------------------------------------------
        scroll = ctk.CTkScrollableFrame(self, fg_color="transparent")
        scroll.grid(row=1, column=0, sticky="nsew", padx=32, pady=(20, 24))
        self.grid_rowconfigure(1, weight=1)
        scroll.grid_columnconfigure(0, weight=1)

        row_idx = [0]

        def section(title: str) -> None:
            ctk.CTkLabel(
                scroll,
                text=title.upper(),
                font=ctk.CTkFont(size=10, weight="bold"),
                text_color=C["muted"],
                anchor="w",
            ).grid(row=row_idx[0], column=0, sticky="w", pady=(18, 4))
            row_idx[0] += 1

        def toggle_row(label: str, sub: str, key: str) -> ctk.CTkSwitch:
            card = ctk.CTkFrame(
                scroll,
                fg_color=C["panel"],
                corner_radius=10,
                border_width=1,
                border_color=C["border"],
            )
            card.grid(row=row_idx[0], column=0, sticky="ew", pady=(0, 8))
            card.grid_columnconfigure(0, weight=1)
            row_idx[0] += 1

            txt_col = ctk.CTkFrame(card, fg_color="transparent")
            txt_col.grid(row=0, column=0, sticky="w", padx=18, pady=14)
            ctk.CTkLabel(
                txt_col, text=label,
                font=ctk.CTkFont(size=13, weight="bold"),
                text_color=C["white"], anchor="w",
            ).pack(anchor="w")
            ctk.CTkLabel(
                txt_col, text=sub,
                font=ctk.CTkFont(size=11),
                text_color=C["muted"], anchor="w",
            ).pack(anchor="w")

            perms = self._config.setdefault("permissions", {})
            var = ctk.BooleanVar(value=bool(perms.get(key, True)))

            sw = ctk.CTkSwitch(
                card,
                text="",
                variable=var,
                progress_color=C["accent"],
                button_color=C["white"],
                button_hover_color=C["accent"],
                command=lambda k=key, v=var: self._toggle(k, v.get()),
            )
            sw.grid(row=0, column=1, padx=18)
            return sw

        # -- Protection section --------------------------------------------
        section("Protection")
        toggle_row(
            "Process Scanner",
            "Monitor running processes for ransomware behaviour",
            "process_scan",
        )
        toggle_row(
            "File System Watcher",
            "Detect rapid file renaming and encryption patterns",
            "file_watch",
        )
        toggle_row(
            "Registry Monitor",
            "Watch startup keys for persistence mechanisms",
            "registry_watch",
        )
        
        # -- Demo Mode section ----------------------------------------------
        section("Demo Mode")
        
        # Check current demo mode state
        import demo_data
        demo_enabled = demo_data.is_demo_mode()
        
        demo_card = ctk.CTkFrame(
            scroll,
            fg_color=C["panel"],
            corner_radius=10,
            border_width=1,
            border_color=C["border"],
        )
        demo_card.grid(row=row_idx[0], column=0, sticky="ew", pady=(0, 8))
        demo_card.grid_columnconfigure(0, weight=1)
        row_idx[0] += 1

        txt_col = ctk.CTkFrame(demo_card, fg_color="transparent")
        txt_col.grid(row=0, column=0, sticky="w", padx=18, pady=14)
        
        ctk.CTkLabel(
            txt_col, 
            text="Demo Mode" + (" - ACTIVE" if demo_enabled else ""),
            font=ctk.CTkFont(size=13, weight="bold"),
            text_color=C["accent"] if demo_enabled else C["white"],
            anchor="w",
        ).pack(anchor="w")
        
        ctk.CTkLabel(
            txt_col, 
            text="Use simulated data for demonstrations (no real scanning)",
            font=ctk.CTkFont(size=11),
            text_color=C["muted"], 
            anchor="w",
        ).pack(anchor="w")

        demo_var = ctk.BooleanVar(value=demo_enabled)

        demo_sw = ctk.CTkSwitch(
            demo_card,
            text="",
            variable=demo_var,
            progress_color=C["accent"],
            button_color=C["white"],
            button_hover_color=C["accent"],
            command=lambda: self._toggle_demo_mode(demo_var.get()),
        )
        demo_sw.grid(row=0, column=1, padx=18)
        
        # Warning label
        if demo_enabled:
            warning = ctk.CTkLabel(
                demo_card,
                text="\u26a0 Restart application to disable demo mode",
                font=ctk.CTkFont(size=10),
                text_color=C["yellow"],
            )
            warning.grid(row=1, column=0, columnspan=2, sticky="w", padx=18, pady=(0, 14))


        # -- Startup section -----------------------------------------------
        section("Startup")
        toggle_row(
            "Launch at Windows startup",
            "Adds SentinelML to HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run (no admin needed)",
            "autostart",
        )

        # -- About section -------------------------------------------------
        section("About")
        about_card = ctk.CTkFrame(
            scroll,
            fg_color=C["panel"],
            corner_radius=10,
            border_width=1,
            border_color=C["border"],
        )
        about_card.grid(row=row_idx[0], column=0, sticky="ew", pady=(0, 8))
        row_idx[0] += 1

        from constants import APP_VERSION
        ctk.CTkLabel(
            about_card,
            text=f"SentinelML V2  ·  Version {APP_VERSION}\n"
                 "Memory-Forensics-Based Ransomware Detection\n"
                 "Python  ·  CustomTkinter  ·  scikit-learn",
            font=ctk.CTkFont(size=12),
            text_color=C["muted"],
            justify="left",
        ).pack(anchor="w", padx=18, pady=18)

    # -- Persistence -------------------------------------------------------
    def _toggle(self, key: str, value: bool) -> None:
        self._config.setdefault("permissions", {})[key] = value
        cfg.save(self._config)

        if key == "autostart":
            self._handle_autostart(value)
    
    def _toggle_demo_mode(self, enable: bool) -> None:
        """Toggle demo mode."""
        import demo_data
        
        if enable:
            demo_data.enable_demo_mode()
            # Show info dialog
            try:
                import tkinter
                from tkinter import messagebox
                messagebox.showinfo(
                    "Demo Mode Enabled",
                    "Demo mode is now enabled.\n\n"
                    "The application will use simulated data for demonstrations.\n\n"
                    "Restart the application for changes to take full effect."
                )
            except Exception:
                pass
        else:
            # Cannot disable demo mode without restart
            try:
                import tkinter
                from tkinter import messagebox
                messagebox.showwarning(
                    "Restart Required",
                    "To disable demo mode, restart the application without the --demo flag."
                )
            except Exception:
                pass

    @staticmethod
    def _handle_autostart(enable: bool) -> None:
        """Add / remove SentinelML from the Windows user startup registry key."""
        try:
            import winreg, sys, os
            from pathlib import Path
            from utils.paths import resource_path

            key_path = r"Software\Microsoft\Windows\CurrentVersion\Run"
            if getattr(sys, "frozen", False):
                cmd = f'"{sys.executable}"'
            else:
                pythonw = Path(sys.executable).parent / "pythonw.exe"
                if not pythonw.exists():
                    pythonw = Path(sys.executable)
                app_py = resource_path("app.py")
                cmd = f'"{pythonw}" "{app_py}"'

            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_SET_VALUE
            ) as k:
                if enable:
                    winreg.SetValueEx(k, "SentinelML", 0, winreg.REG_SZ, cmd)
                else:
                    try:
                        winreg.DeleteValue(k, "SentinelML")
                    except FileNotFoundError:
                        pass  # Already removed
        except Exception:
            pass  # Non-fatal on non-Windows
        # -- SentinelAI ----------------------------------------------------
        section("SentinelAI Copilot")
        
        ai_card = ctk.CTkFrame(scroll, fg_color=C["panel"], corner_radius=10, border_width=1, border_color=C["border"])
        ai_card.grid(row=row_idx[0], column=0, sticky="ew", pady=(0, 8))
        ai_card.grid_columnconfigure(0, weight=1)
        row_idx[0] += 1
        
        ai_cfg = self._config.setdefault("ai", {})
        
        # 1. Enable Toggle
        toggle_frame = ctk.CTkFrame(ai_card, fg_color="transparent")
        toggle_frame.pack(fill="x", padx=18, pady=10)
        ctk.CTkLabel(toggle_frame, text="Enable SentinelAI", font=ctk.CTkFont(size=13, weight="bold"), text_color=C["white"]).pack(side="left")
        
        ai_var = ctk.BooleanVar(value=bool(ai_cfg.get("enabled", True)))
        def _on_ai_toggle():
            ai_cfg["enabled"] = ai_var.get()
            import config as cfg
            cfg.save(self._config)
            if hasattr(self._main_window, 'ai_copilot'):
                self._main_window.ai_copilot.config = ai_cfg
                import threading
                threading.Thread(target=self._main_window.ai_copilot.initialize, daemon=True).start()
        ctk.CTkSwitch(toggle_frame, text="", command=_on_ai_toggle, variable=ai_var, onvalue=True, offvalue=False, progress_color=C["accent"]).pack(side="right")
        
        # 2. Provider Selection
        prov_frame = ctk.CTkFrame(ai_card, fg_color="transparent")
        prov_frame.pack(fill="x", padx=18, pady=5)
        ctk.CTkLabel(prov_frame, text="AI Backend", font=ctk.CTkFont(size=12), text_color=C["muted"]).pack(side="left")
        
        backend_var = ctk.StringVar(value=ai_cfg.get("backend", "auto"))
        def _on_backend(choice):
            ai_cfg["backend"] = choice
            import config as cfg
            cfg.save(self._config)
        ctk.CTkOptionMenu(prov_frame, variable=backend_var, values=["auto", "ollama", "gemini"], command=_on_backend, fg_color=C["card"]).pack(side="right")
        
        # 3. Gemini API Key
        key_frame = ctk.CTkFrame(ai_card, fg_color="transparent")
        key_frame.pack(fill="x", padx=18, pady=5)
        ctk.CTkLabel(key_frame, text="Gemini API Key (Cloud)", font=ctk.CTkFont(size=12), text_color=C["muted"]).pack(side="left")
        
        key_entry = ctk.CTkEntry(key_frame, width=200, show="*")
        key_entry.pack(side="right")
        key_entry.insert(0, ai_cfg.get("gemini_api_key", ""))
        
        def _save_key(*args):
            ai_cfg["gemini_api_key"] = key_entry.get()
            import config as cfg
            cfg.save(self._config)
        key_entry.bind("<FocusOut>", _save_key)
        
        # 4. Test & Status
        test_frame = ctk.CTkFrame(ai_card, fg_color="transparent")
        test_frame.pack(fill="x", padx=18, pady=10)
        
        status_lbl = ctk.CTkLabel(test_frame, text="Status: UNKNOWN", font=ctk.CTkFont(size=12, weight="bold"))
        status_lbl.pack(side="left")
        
        def _test_ai():
            _save_key()
            status_lbl.configure(text="Status: TESTING...", text_color=C["orange"])
            self.update_idletasks()
            
            import threading
            def _run():
                if hasattr(self._main_window, 'ai_copilot'):
                    self._main_window.ai_copilot.config = ai_cfg
                    self._main_window.ai_copilot.initialize()
                    status = self._main_window.ai_copilot.status
                    color = C["green"] if status == "READY" else C["red"]
                    self.after(0, lambda: status_lbl.configure(text=f"Status: {status}", text_color=color))
            threading.Thread(target=_run, daemon=True).start()
            
        ctk.CTkButton(test_frame, text="TEST AI", width=100, command=_test_ai, fg_color=C["card"], hover_color=C["card"]).pack(side="right")

