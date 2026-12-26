
"""

SentinelML V2 — Unified Dashboard Page

=======================================

Professional cybersecurity monitoring and behavioral detection dashboard:

- System status card with live telemetry metrics

- Fast Live Scan button (genuine read-only host filesystem and process scan)

- Safe Ransomware Simulation button (strictly contained inside temp_sandbox/)

- Behavioral Risk Meter with calibrated Random Forest tree votes

- Stat tiles (scans, threats, blocked, guard uptime)

- Guard status indicator

- Live event timeline & alert feed with real-time audit trail

- Incident Evidence & Telemetry Inspector modal

- Safe sandbox cleanup and reset

"""



import os

import time

import datetime

import threading

import queue

import tkinter as tk

from tkinter import messagebox, filedialog

from pathlib import Path

from typing import Optional, Dict, Any, List



import customtkinter as ctk

import numpy as np



from constants import COLOURS as C

from utils.logging_config import get_gui_logger

from gui.pages.scan_visualizer import ScanVisualizer

from scanner.scan_engine import ScanEngine, ScanType, ScanState, ScanResult

from ml.predictor import MLPredictor, FEATURE_NAMES, normalize_risk_score

from alerts.alert_manager import get_alert_manager



log = get_gui_logger()



# Feature metadata for the evidence inspector

FEATURE_META = {

    "total_processes": ("Process Count", "psutil process enumeration", "processes"),

    "suspicious_process_count": ("Suspicious Process Count", "Uncommon names/paths proxy", "processes"),

    "avg_entropy": ("Average File Entropy", "Shannon entropy on scanned files", "bits/byte"),

    "max_entropy": ("Maximum File Entropy", "Peak Shannon entropy observed", "bits/byte"),

    "high_entropy_region_count": ("High Entropy Regions", "Files/blocks exceeding 7.0 bits/byte", "regions"),

    "malfind_injection_count": ("Code Injection (Malfind)", "PAGE_EXECUTE_READWRITE memory heuristics", "findings"),

    "crypto_dll_count": ("Crypto DLL References", "bcrypt.dll / crypt32.dll loaded", "modules"),

    "cmd_vssadmin_count": ("Shadow Copy Tampering", "vssadmin delete shadows command lines", "commands"),

    "network_connection_count": ("Active Network Connections", "psutil net_connections() count", "connections"),

    "unique_external_ips": ("Unique External IPs", "Remote public endpoint count", "IP addresses"),

    "file_handle_count": ("Open File Handles", "Process handle table enumeration", "handles"),

    "registry_handle_count": ("Registry Handles", "System registry handle proxy", "handles"),

    "orphan_process_count": ("Orphan Processes", "Processes with terminated parent PIDs", "processes"),

    "powershell_process_count": ("PowerShell Instances", "Active powershell.exe / pwsh.exe", "instances"),

    "unsigned_module_count": ("Unsigned Modules", "Untrusted/unsigned binary proxy", "modules"),

    "suspicious_mutex_count": ("Suspicious Mutexes", "Known malware mutex name patterns", "mutexes"),

    "abnormal_privilege_count": ("Abnormal Privileges", "SeDebugPrivilege / elevation heuristics", "privileges"),

    "suspicious_thread_count": ("Suspicious Threads", "Hidden/unbacked thread proxy", "threads"),

    "defender_tampering_count": ("Defender Tampering", "MpPreference / SecurityHealth tampering", "tamper events"),

}





class DashboardPage(ctk.CTkFrame):

    """

    Main product dashboard displayed when SentinelML opens.

    Integrates live host scanning, safe sandbox simulation, real telemetry,

    live activity feed, and transparent incident evidence inspection.

    """



    def __init__(self, master, config: dict, **kwargs):

        super().__init__(master, fg_color=C["bg"], **kwargs)

        self.master = master

        self._main_window = master

        self._config = config



        self._threat_level = "NOT_SCANNED" # NOT_SCANNED, SAFE, WARNING, CRITICAL, SCAN_INCOMPLETE, ANALYSIS_ERROR

        self._guard_active = False        # Background guard status

        self._risk_score = 0.0            # 0.0 to 1.0 (ML probability)

        self._scanning = False            # Operation in progress

        self._is_simulation = False       # True if current/last run was simulation

        self._scans_completed = 0         # Counter

        self._threats_detected = 0        # Counter

        self._last_scan_result: Optional[ScanResult] = None

        self._last_host_scan_result: Optional[ScanResult] = None

        self._last_sim_scan_result: Optional[ScanResult] = None

        self._last_sim_result = None

        self._last_demo_details = None

        self._scan_history: List[Dict[str, Any]] = []

        self._active_engine: Optional[ScanEngine] = None

        self._last_seen_state = None

        self._active_scan_token: Optional[str] = None

        self._header_row = 0



        # Simulation and testing harness

        self._test_lab = None

        self.visualizer: Optional[ScanVisualizer] = None



        # Thread-safe dispatch queue

        self._ui_queue: queue.Queue = queue.Queue()

        self._cancel_requested_flag: bool = False

        self._scan_completion_percent: int = 0

        self._latest_progress_args = None

        self._scan_progress = None

        self._is_destroyed = False

        self._pending_after_ids = set()

        self._rendered_alerts_sig = None

        self._rendered_history_sig = None

        self._feed_container = None

        self._history_container = None



        self._build()

        def _on_destroy(event):

            if event.widget == self:

                self.destroy()

        self.bind("<Destroy>", _on_destroy, add=True)



        # Warm-up cache for the ScanVisualizer: built silently 2s after

        # dashboard loads so the first "Fast Live Scan" click is instant.

        self._warmed_visualizer = None



        self.safe_after(30, self._drain_ui_queue)

        self.safe_after(300, self._refresh_activity_feed)

        self.safe_after(2000, self._prewarm_visualizer)

        log.info("Dashboard page constructed.")



    def safe_after(self, ms: int, fn, *args, **kwargs):

        """Schedule a callback and track its ID for safe cancellation upon page destruction."""

        if getattr(self, "_is_destroyed", False):

            return None

        aid = None

        def wrapper():

            if aid is not None:

                self._pending_after_ids.discard(aid)

            if not getattr(self, "_is_destroyed", False):

                try:

                    if self.winfo_exists():

                        fn(*args, **kwargs)

                except Exception:

                    pass

        aid = self.after(ms, wrapper)

        self._pending_after_ids.add(aid)

        return aid



    def _dispatch_to_main(self, fn, *args, **kwargs) -> None:

        """Thread-safe UI callback dispatcher to eliminate 'main thread is not in main loop' errors."""

        if getattr(self, "_is_destroyed", False):

            return

        # Coalesce high-frequency progress updates to eliminate UI stutter and queue backlog

        if fn == self._update_scan_progress:

            self._latest_progress_args = (fn, args, kwargs)

            if threading.current_thread() is threading.main_thread():

                try:

                    self._drain_ui_queue()

                except Exception:

                    pass

            return



        self._ui_queue.put((fn, args, kwargs))

        if threading.current_thread() is threading.main_thread():

            try:

                self._drain_ui_queue()

            except Exception:

                pass

        else:

            try:

                self.safe_after(0, self._drain_ui_queue)

            except Exception:

                pass



    def _drain_ui_queue(self) -> None:

        """Drain queued background worker callbacks in the Tkinter main thread context."""

        if getattr(self, "_is_destroyed", False) or not self.winfo_exists():

            return

        try:

            # First execute the latest coalesced progress snapshot if present

            if self._latest_progress_args is not None:

                p_fn, p_args, p_kwargs = self._latest_progress_args

                self._latest_progress_args = None

                try:

                    p_fn(*p_args, **p_kwargs)

                except Exception as ex:

                    log.error("Error executing coalesced progress callback: %s", ex, exc_info=True)



            while not self._ui_queue.empty():

                try:

                    fn, args, kwargs = self._ui_queue.get_nowait()

                    fn(*args, **kwargs)

                except queue.Empty:

                    break

                except Exception as ex:

                    log.error("Error executing queued UI callback: %s", ex, exc_info=True)

        finally:

            if self.winfo_exists():

                try:

                    self.safe_after(80, self._drain_ui_queue)

                except Exception:

                    pass



    # ── Build UI Layout ───────────────────────────────────────────────────

    def _build(self) -> None:

        self.grid_columnconfigure(0, weight=3)

        self.grid_columnconfigure(1, weight=3)  # 3D core column

        self.grid_columnconfigure(2, weight=2)  # Risk meter column

        self.grid_rowconfigure(4, weight=1)    # Activity feed expands



        # ── Demo Mode Banner (if configured) ───────────────────────────────

        import demo_data

        if demo_data.is_demo_mode():

            demo_banner = ctk.CTkFrame(

                self,

                fg_color="#ff6b00",

                corner_radius=0,

                height=36

            )

            demo_banner.grid(row=0, column=0, columnspan=2, sticky="ew", padx=0, pady=0)

            ctk.CTkLabel(

                demo_banner,

                text="DEMO MODE ACTIVE — SYNTHETIC DEMONSTRATION DATA",

                font=ctk.CTkFont(size=12, weight="bold"),

                text_color="#000000",

            ).pack(pady=8)

            header_row = 1

        else:

            header_row = 0

        self._header_row = header_row



        # ── Page Header ───────────────────────────────────────────────────

        header = ctk.CTkFrame(self, fg_color="transparent")

        header.grid(row=header_row, column=0, columnspan=3, sticky="ew", padx=28, pady=(20, 0))



        title_box = ctk.CTkFrame(header, fg_color="transparent")

        title_box.pack(side="left")



        ctk.CTkLabel(

            title_box,

            text="Dashboard",

            font=ctk.CTkFont(size=24, weight="bold"),

            text_color=C["white"],

        ).pack(side="left")



        ctk.CTkLabel(

            title_box,

            text="Behavioral Ransomware Defense & Real-Time System Telemetry",

            font=ctk.CTkFont(size=12),

            text_color=C["muted"],

        ).pack(side="left", padx=(14, 0), pady=(4, 0))



        # Status Indicators (Header Right)

        indicators = ctk.CTkFrame(header, fg_color="transparent")

        indicators.pack(side="right")



        self._host_status_label = ctk.CTkLabel(

            indicators,

            text="● Host: Monitored",

            font=ctk.CTkFont(size=11, weight="bold"),

            text_color=C["accent"],

        )

        self._host_status_label.pack(side="left", padx=(0, 16))

        self._sandbox_status_label = self._host_status_label



        self._guard_status_label = ctk.CTkLabel(

            indicators,

            text="⬤ Guard: Inactive",

            font=ctk.CTkFont(size=11, weight="bold"),

            text_color=C["muted"],

        )

        self._guard_status_label.pack(side="left")



        # ── Status Card (Row 1, Column 0) ─────────────────────────────────

        status_card = ctk.CTkFrame(

            self,

            fg_color=C["panel"],

            corner_radius=12,

            border_width=1,

            border_color=C["border"],

        )

        status_card.grid(row=header_row + 1, column=0, sticky="nsew", padx=(28, 8), pady=(16, 0))

        status_card.grid_columnconfigure(1, weight=1)



        # Status indicator dot

        self._status_dot = ctk.CTkLabel(

            status_card,

            text="●",

            font=ctk.CTkFont(size=30),

            text_color=C["muted"],

        )

        self._status_dot.grid(row=0, column=0, padx=(20, 12), pady=(18, 4), sticky="n")



        # Status content container

        content_box = ctk.CTkFrame(status_card, fg_color="transparent")

        content_box.grid(row=0, column=1, sticky="nsew", pady=(18, 4))

        content_box.grid_columnconfigure(0, weight=1)



        # Title row with badge

        title_row = ctk.CTkFrame(content_box, fg_color="transparent")

        title_row.pack(fill="x", anchor="w")



        self._status_title = ctk.CTkLabel(

            title_row,

            text="READY TO SCAN",

            font=ctk.CTkFont(size=17, weight="bold"),

            text_color=C["white"],

        )

        self._status_title.pack(side="left")



        self._status_badge = ctk.CTkLabel(

            title_row,

            text="  [NOT YET SCANNED]  ",

            font=ctk.CTkFont(family="Consolas", size=10, weight="bold"),

            text_color=C["accent"],

            fg_color="#0a2540",

            corner_radius=4,

            height=22

        )

        self._status_badge.pack(side="left", padx=(12, 0))



        # Status description

        self._status_desc = ctk.CTkLabel(

            content_box,

            text="System is idle and ready for inspection. Run Fast Live Scan to inspect filesystem entropy and active process behavior.",

            font=ctk.CTkFont(size=12),

            text_color=C["muted"],

            anchor="w",

            wraplength=420,

            justify="left",

        )

        self._status_desc.pack(fill="x", anchor="w", pady=(6, 6))



        # Live Scan Stage & Active Path Row

        self._live_info_strip = ctk.CTkFrame(content_box, fg_color="transparent")

        self._live_info_strip.pack(fill="x", anchor="w", pady=(0, 8))



        self._stage_badge = ctk.CTkLabel(

            self._live_info_strip,

            text="STAGE: IDLE",

            font=ctk.CTkFont(family="Consolas", size=9, weight="bold"),

            text_color=C["muted"],

            fg_color="#121824",

            corner_radius=4,

            height=20,

            padx=8

        )

        self._stage_badge.pack(side="left", padx=(0, 10))



        self._active_path_label = ctk.CTkLabel(

            self._live_info_strip,

            text="No active scan in progress",

            font=ctk.CTkFont(size=11),

            text_color=C["muted"],

            anchor="w",

            wraplength=340

        )

        self._active_path_label.pack(side="left", fill="x", expand=True)



        # Dedicated Scan Completion Progress Bar (0% - 100%)

        # Strictly separated from the Behavioral Risk Meter

        self._scan_progress = ctk.CTkProgressBar(

            content_box,

            width=420,

            height=6,

            corner_radius=3,

            progress_color=C["accent"],

            fg_color="#182030"

        )

        self._scan_progress.pack(fill="x", anchor="w", pady=(0, 10))

        self._scan_progress.set(0.0)



        # Action Buttons Strip

        action_strip = ctk.CTkFrame(content_box, fg_color="transparent")

        action_strip.pack(fill="x", anchor="w", pady=(0, 14))



        self._scan_btn = ctk.CTkButton(

            action_strip,

            text="⚡ Fast Live Scan",

            font=ctk.CTkFont(family="Segoe UI Symbol", size=12, weight="bold"),

            fg_color=C["accent"],

            hover_color="#00b896",

            text_color="#0d1117",

            corner_radius=6,

            width=140,

            height=34,

            command=self._on_scan,

        )

        self._scan_btn.pack(side="left", padx=(0, 8))



        self._cancel_scan_btn = ctk.CTkButton(

            action_strip,

            text="✕ Cancel",

            font=ctk.CTkFont(family="Segoe UI Symbol", size=12, weight="bold"),

            fg_color="transparent",

            hover_color="#161b22",

            text_color="#484f58",

            text_color_disabled="#484f58",

            border_width=1,

            border_color="#262c36",

            corner_radius=6,

            width=85,

            height=34,

            command=self.cancel_scan,

            state="disabled",

        )

        self._cancel_scan_btn.pack(side="left", padx=(0, 8))



        self._evidence_btn = ctk.CTkButton(

            action_strip,

            text="📄 View Incident Report",

            font=ctk.CTkFont(size=12),

            fg_color=C["card"],

            hover_color=C["border"],

            text_color=C["white"],

            border_width=1,

            border_color=C["border"],

            corner_radius=6,

            width=165,

            height=34,

            command=self._open_evidence_dialog,

        )

        self._evidence_btn.pack(side="left")



        # Removed from normal UI; attributes retained for backwards compatibility

        self._sim_btn = None

        self._clean_btn = None



        # ── 3D Sentinel Shield Core Card (Row 1, Column 1) ────────────────

        core_card = ctk.CTkFrame(

            self,

            fg_color=C["panel"],

            corner_radius=12,

            border_width=1,

            border_color=C["border"],

        )

        core_card.grid(row=header_row + 1, column=1, sticky="nsew", padx=(8, 8), pady=(16, 0))

        core_card.grid_rowconfigure(1, weight=1)

        core_card.grid_columnconfigure(0, weight=1)



        core_top = ctk.CTkFrame(core_card, fg_color="transparent")

        core_top.grid(row=0, column=0, sticky="ew", padx=16, pady=(12, 4))



        ctk.CTkLabel(

            core_top,

            text="SENTINEL CORE 3D",

            font=ctk.CTkFont(family="Consolas", size=10, weight="bold"),

            text_color=C["muted"],

        ).pack(side="left")



        self._core_status_badge = ctk.CTkLabel(

            core_top,

            text="● TELEMETRY ACTIVE",

            font=ctk.CTkFont(family="Consolas", size=9, weight="bold"),

            text_color="#00d4ff",

            fg_color="#0c223a",

            corner_radius=4,

            height=20,

            padx=8,

        )

        self._core_status_badge.pack(side="right")



        from gui.dashboard_3d import Dashboard3DCore

        self._core_3d = Dashboard3DCore(

            core_card,

            width=360,

            height=205,

        )

        self._core_3d.grid(row=1, column=0, sticky="nsew", padx=10, pady=(0, 10))



        # ── Behavioral Risk Meter (Row 1, Column 2) ───────────────────────

        self._build_risk_meter(header_row + 1)



        # ── Stat Tiles Row (Row 2, Column 0-1) ─────────────────────────────

        tiles_row = ctk.CTkFrame(self, fg_color="transparent")

        tiles_row.grid(row=header_row + 2, column=0, columnspan=3, sticky="new", padx=28, pady=16)

        tiles_row.grid_columnconfigure((0, 1, 2, 3), weight=1, uniform="tile")



        self._tile_scans   = self._make_tile(tiles_row, "Scans Today",    "0",  C["accent2"],  0)

        self._tile_threats = self._make_tile(tiles_row, "Threats Found",  "0",  C["red"],      1)

        self._tile_blocked = self._make_tile(tiles_row, "Blocked / Guard","0",  C["green"],    2)

        self._tile_uptime  = self._make_tile(tiles_row, "Guard Uptime",   "0m", C["yellow"],   3)



        # ── Lower Section Header (Row 3, Column 0-1) ───────────────

        feed_header = ctk.CTkFrame(self, fg_color="transparent")

        feed_header.grid(row=header_row + 3, column=0, columnspan=3, sticky="ew", padx=28, pady=(4, 8))



        self._view_segmented = ctk.CTkSegmentedButton(

            feed_header,

            values=["Live SOC Feed", "Scan Audit History"],

            command=self._on_switch_view,

            font=ctk.CTkFont(size=11, weight="bold"),

            fg_color="#121824",

            selected_color="#182c4f",

            selected_hover_color="#233d6b",

            text_color=C["white"]

        )

        self._view_segmented.set("Live SOC Feed")

        self._view_segmented.pack(side="left")



        self._feed_subtitle = ctk.CTkLabel(

            feed_header,

            text="— Real-time security telemetry & alert events",

            font=ctk.CTkFont(size=12),

            text_color=C["muted"],

        )

        self._feed_subtitle.pack(side="left", padx=(12, 0))



        ctk.CTkButton(

            feed_header,

            text="↻ Refresh",

            font=ctk.CTkFont(size=11),

            width=80,

            height=26,

            fg_color=C["panel"],

            hover_color=C["card"],

            text_color=C["muted"],

            border_width=1,

            border_color=C["border"],

            command=self._on_refresh_current_view,

        ).pack(side="right")



        # ── Activity Feed Scrollable Frame (Row 4, Column 0-1) ────────────

        self._feed_scroll = ctk.CTkScrollableFrame(

            self,

            fg_color=C["panel"],

            corner_radius=12,

            border_width=1,

            border_color=C["border"],

            height=220,

        )

        self._feed_scroll.grid(row=header_row + 4, column=0, columnspan=3, sticky="nsew", padx=28, pady=(0, 20))

        self._feed_scroll.grid_columnconfigure(0, weight=1)



        # ── Scan Audit History Scrollable Frame (Row 4, Column 0-1, initially hidden) ──

        self._history_scroll = ctk.CTkScrollableFrame(

            self,

            fg_color=C["panel"],

            corner_radius=12,

            border_width=1,

            border_color=C["border"],

            height=220,

        )

        self._history_scroll.grid_columnconfigure(0, weight=1)



    def _build_risk_meter(self, row: int) -> None:

        """Build the Risk Meter card."""

        risk_frame = ctk.CTkFrame(

            self,

            fg_color=C["panel"],

            corner_radius=12,

            border_width=1,

            border_color=C["border"],

            width=210,

        )

        risk_frame.grid(row=row, column=2, sticky="nsew", padx=(8, 28), pady=(16, 0))

        risk_frame.grid_propagate(False)



        ctk.CTkLabel(

            risk_frame,

            text="BEHAVIORAL RISK METER",

            font=ctk.CTkFont(family="Consolas", size=10, weight="bold"),

            text_color=C["muted"],

        ).pack(pady=(16, 4))



        # Risk score display

        self._risk_score_label = ctk.CTkLabel(

            risk_frame,

            text="--%",

            font=ctk.CTkFont(size=30, weight="bold"),

            text_color=C["muted"],

        )

        self._risk_score_label.pack(pady=(2, 6))



        # Progress bar

        self._risk_progress = ctk.CTkProgressBar(

            risk_frame,

            width=165,

            height=10,

            corner_radius=5,

            progress_color=C["muted"],

        )

        self._risk_progress.pack(pady=(0, 10))

        self._risk_progress.set(0.0)



        # Risk level label

        self._risk_level_label = ctk.CTkLabel(

            risk_frame,

            text="NOT SCANNED",

            font=ctk.CTkFont(size=12, weight="bold"),

            text_color=C["muted"],

        )

        self._risk_level_label.pack(pady=(0, 4))



        # Tree vote breakdown label

        self._tree_votes_label = ctk.CTkLabel(

            risk_frame,

            text="Awaiting Scan Execution",

            font=ctk.CTkFont(family="Consolas", size=9),

            text_color=C["muted"],

        )

        self._tree_votes_label.pack(pady=(0, 2))



        ctk.CTkLabel(

            risk_frame,

            text="ML Risk Probability",

            font=ctk.CTkFont(family="Consolas", size=9),

            text_color=C["muted"],

        ).pack(pady=(2, 0))



        # Context sublabel

        self._risk_context_label = ctk.CTkLabel(

            risk_frame,

            text="Random Forest RF-19 (100 Trees)",

            font=ctk.CTkFont(size=10),

            text_color=C["muted"],

        )

        self._risk_context_label.pack(pady=(0, 12))



    @staticmethod

    def _make_tile(parent, label: str, value: str, accent: str, col: int) -> ctk.CTkLabel:

        """Create a stat tile and return the value label for updates."""

        card = ctk.CTkFrame(

            parent,

            fg_color=C["panel"],

            corner_radius=10,

            border_width=1,

            border_color=C["border"],

        )

        card.grid(row=0, column=col, padx=(0, 12) if col < 3 else 0, sticky="ew")



        ctk.CTkLabel(

            card,

            text=label,

            font=ctk.CTkFont(size=11),

            text_color=C["muted"],

        ).pack(anchor="w", padx=16, pady=(12, 2))



        val_lbl = ctk.CTkLabel(

            card,

            text=value,

            font=ctk.CTkFont(size=24, weight="bold"),

            text_color=accent,

        )

        val_lbl.pack(anchor="w", padx=16, pady=(0, 14))

        return val_lbl



    # ── Visualizer Management ─────────────────────────────────────────────

    def _close_visualizer(self) -> None:

        """Safely dismiss the 3D visualizer overlay and immediately repaint dashboard."""

        if hasattr(self, "_core_3d") and self._core_3d:

            self._core_3d.resume()

        vis = getattr(self, "visualizer", None)

        if vis:

            self.visualizer = None

            try:

                vis.place_forget()

            except Exception:

                pass

            try:

                self.update_idletasks()

            except Exception:

                pass

            try:

                vis.destroy()

            except Exception:

                pass

            try:

                self.lift()

                self.update_idletasks()

            except Exception:

                pass

        if getattr(self, "_pending_feed_refresh", False):

            self._pending_feed_refresh = False

            self._on_refresh_current_view()



    def _set_cancel_button_state(self, mode: str) -> None:

        """Set visual and functional state of the Cancel button (mode: 'idle', 'scanning', 'cancelling')."""

        if not hasattr(self, "_cancel_scan_btn"):

            return

        try:

            if not self._cancel_scan_btn.winfo_exists():

                return

        except Exception:

            return

        if mode == "scanning":

            self._cancel_scan_btn.configure(

                text="✕ Cancel",

                state="normal",

                fg_color="#2b1a1a",

                hover_color="#3d2424",

                border_color="#f85149",

                text_color="#ff7b72",

                text_color_disabled="#8b949e",

                cursor="hand2"

            )

        elif mode == "cancelling":

            self._cancel_scan_btn.configure(

                text="Cancelling…",

                state="disabled",

                fg_color="#1a1515",

                hover_color="#1a1515",

                border_color="#482424",

                text_color="#8b949e",

                text_color_disabled="#8b949e",

                cursor="arrow"

            )

        else:

            self._cancel_scan_btn.configure(

                text="✕ Cancel",

                state="disabled",

                fg_color="transparent",

                hover_color="#161b22",

                border_color="#262c36",

                text_color="#484f58",

                text_color_disabled="#484f58",

                cursor="arrow"

            )



    def cancel_scan(self) -> None:

        """Cancel the active host scan."""

        if not getattr(self, "_scanning", False) or getattr(self, "_cancel_requested_flag", False):

            return

        log.info("User requested cancellation of active scan")

        self._cancel_requested_flag = True

        if hasattr(self, "_core_3d") and self._core_3d:

            self._core_3d.set_state("SCAN_INCOMPLETE")

        if self._active_engine:

            self._active_engine.cancel()

        self._set_cancel_b
