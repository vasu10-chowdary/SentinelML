"""
SentinelML V2 — Dashboard page
================================
Professional dashboard with:
- System status card
- Fast Live Scan button (Phase 7: connected to ML)
- Risk meter visualization
- Stat tiles (scans, threats, blocked, uptime)
- Guard status indicator
- Recent activity feed
"""

from gui.pages.scan_visualizer import ScanVisualizer
import time
import queue
import threading
import customtkinter as ctk
from constants import COLOURS as C
from utils.logging_config import get_gui_logger
from utils.platform_utils import is_admin

log = get_gui_logger()


class DashboardPage(ctk.CTkFrame):
    """Main dashboard displayed when the app opens."""

    def __init__(self, master, config: dict, **kwargs):
        super().__init__(master, fg_color=C["bg"], **kwargs)
        self._config = config
        self._threat_level = "SAFE"  # SAFE, WARNING, CRITICAL
        self._guard_active = False   # Guard status
        self._risk_score = 0.0       # 0.0 to 1.0
        self._scanning = False       # Scan in progress
        self._scans_completed = 0    # Counter
        self._threats_found = 0      # Counter
        self._last_scan_result = None  # Set after first scan completes

        # Worker thread and thread-safe queue
        self._scan_queue = queue.Queue()
        self._cancel_event = threading.Event()
        self._scan_thread = None
        self._engine = None
        self._is_admin = is_admin()

        # ML components (lazy loaded)
        self._predictor = None
        self._scanner = None
        
        self._build()

    # ── Build ─────────────────────────────────────────────────────────────
    def _build(self) -> None:
        import demo_data
        is_demo = demo_data.is_demo_mode()
        self._is_demo = is_demo

        self.grid_columnconfigure(0, weight=1)
        self.grid_columnconfigure(1, weight=0)  # Risk meter column

        # ── Simulated Telemetry / Demo Mode Banner (row=0) ───────────────
        self._sim_banner = ctk.CTkFrame(
            self,
            fg_color="#ff6b00",
            corner_radius=0,
            height=40,
        )
        self._sim_banner.grid(row=0, column=0, columnspan=2, sticky="ew", padx=0, pady=0)
        self._sim_banner_lbl = ctk.CTkLabel(
            self._sim_banner,
            text="⚠️ SIMULATED TELEMETRY ACTIVE — Harmless Synthetic Input (Real ML Evaluation | Alerts Isolated to alerts_demo.json)",
            font=ctk.CTkFont(size=13, weight="bold"),
            text_color="#000000",
        )
        self._sim_banner_lbl.pack(pady=9)
        if not is_demo:
            self._sim_banner.grid_remove()

        header_row = 1

        # ── Page header ──────────────────────────────────────────────────
        header = ctk.CTkFrame(self, fg_color="transparent")
        header.grid(row=header_row, column=0, columnspan=2, sticky="ew", padx=32, pady=(28, 0))

        ctk.CTkLabel(
            header,
            text="Dashboard",
            font=ctk.CTkFont(size=26, weight="bold"),
            text_color=C["white"],
        ).pack(side="left")

        ctk.CTkLabel(
            header,
            text="Real-time threat detection and system monitoring",
            font=ctk.CTkFont(size=13),
            text_color=C["muted"],
        ).pack(side="left", padx=(14, 0), pady=(6, 0))
        
        # Guard status indicator in header
        self._guard_status_label = ctk.CTkLabel(
            header,
            text="⬤ Guard: Inactive",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color=C["muted"],
        )
        self._guard_status_label.pack(side="right")

        # ── Limited Visibility Caution Banner ────────────────────────────
        self._visibility_banner = ctk.CTkFrame(
            self,
            fg_color="#241a08",
            border_width=1,
            border_color=C["yellow"],
            corner_radius=8,
        )
        self._visibility_banner.grid(row=header_row + 1, column=0, columnspan=2, sticky="ew", padx=32, pady=(16, 0))
        
        banner_content = ctk.CTkFrame(self._visibility_banner, fg_color="transparent")
        banner_content.pack(fill="x", padx=16, pady=8)

        self._visibility_label = ctk.CTkLabel(
            banner_content,
            text="⚠️ Limited visibility: Running as standard user. Some system processes could not be inspected.",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color=C["yellow"],
            anchor="w",
        )
        self._visibility_label.pack(side="left", fill="x", expand=True)

        self._restart_admin_btn = ctk.CTkButton(
            banner_content,
            text="Restart as administrator",
            font=ctk.CTkFont(size=11, weight="bold"),
            fg_color=C["yellow"],
            hover_color="#b8831a",
            text_color="#000000",
            height=28,
            command=self._restart_as_admin,
        )
        self._restart_admin_btn.pack(side="right", padx=(10, 0))

        if self._is_admin or is_demo:
            self._visibility_banner.grid_remove()

        # ── Status card ──────────────────────────────────────────────────
        status_card = ctk.CTkFrame(
            self,
            fg_color=C["panel"],
            corner_radius=14,
            border_width=1,
            border_color=C["border"],
        )
        status_card.grid(row=header_row + 2, column=0, sticky="ew", padx=32, pady=(18, 0))
        status_card.grid_columnconfigure(1, weight=1)

        # Status indicator dot
        self._status_dot = ctk.CTkLabel(
            status_card,
            text="●",
            font=ctk.CTkFont(size=28),
            text_color=C["green"],
        )
        self._status_dot.grid(row=0, column=0, padx=(24, 12), pady=18, rowspan=4)

        self._status_title = ctk.CTkLabel(
            status_card,
            text="SYSTEM SAFE",
            font=ctk.CTkFont(size=18, weight="bold"),
            text_color=C["green"],
            anchor="w",
        )
        self._status_title.grid(row=0, column=1, sticky="w", pady=(18, 2))

        self._status_subtitle = ctk.CTkLabel(
            status_card,
            text="",
            font=ctk.CTkFont(size=14, weight="bold"),
            text_color=C["white"],
            anchor="w",
        )
        self._status_subtitle.grid(row=1, column=1, sticky="w", pady=(0, 2))
        self._status_subtitle.grid_remove()

        self._status_desc = ctk.CTkLabel(
            status_card,
            text="No threats detected. Real-time protection active.",
            font=ctk.CTkFont(size=12),
            text_color=C["muted"],
            anchor="w",
        )
        self._status_desc.grid(row=2, column=1, sticky="w", pady=(0, 2))

        self._scan_phase_lbl = ctk.CTkLabel(
            status_card,
            text="",
            font=ctk.CTkFont(size=11),
            text_color=C["accent2"],
            anchor="w",
        )
        self._scan_phase_lbl.grid(row=3, column=1, sticky="w", pady=(0, 2))

        self._scan_progress_bar = ctk.CTkProgressBar(
            status_card,
            width=220,
            height=6,
            corner_radius=3,
            progress_color=C["accent"],
        )
        self._scan_progress_bar.grid(row=4, column=1, sticky="w", pady=(0, 8))
        self._scan_progress_bar.set(0.0)

        # Compact scan telemetry strip (Files, Processes, Duration, Detection Engine)
        meta_bar = ctk.CTkFrame(
            status_card,
            fg_color=C["bg"],
            corner_radius=8,
            border_width=1,
            border_color=C["border"],
        )
        meta_bar.grid(row=5, column=0, columnspan=3, sticky="ew", padx=20, pady=(2, 16))
        meta_bar.grid_columnconfigure((0, 1, 2, 3), weight=1)

        self._meta_files_lbl = ctk.CTkLabel(
            meta_bar, text="Files scanned: —", font=ctk.CTkFont(size=11, weight="bold"), text_color=C["white"],
        )
        self._meta_files_lbl.grid(row=0, column=0, padx=10, pady=7, sticky="w")

        self._meta_procs_lbl = ctk.CTkLabel(
            meta_bar, text="Processes inspected: —", font=ctk.CTkFont(size=11, weight="bold"), text_color=C["white"],
        )
        self._meta_procs_lbl.grid(row=0, column=1, padx=10, pady=7, sticky="w")

        self._meta_dur_lbl = ctk.CTkLabel(
            meta_bar, text="Duration: —", font=ctk.CTkFont(size=11, weight="bold"), text_color=C["white"],
        )
        self._meta_dur_lbl.grid(row=0, column=2, padx=10, pady=7, sticky="w")

        self._meta_engine_lbl = ctk.CTkLabel(
            meta_bar, text="Engine: Standby", font=ctk.CTkFont(size=11, weight="bold"), text_color=C["accent2"],
        )
        self._meta_engine_lbl.grid(row=0, column=3, padx=10, pady=7, sticky="e")

        # Buttons in column 2
        btn_box = ctk.CTkFrame(status_card, fg_color="transparent")
        btn_box.grid(row=0, column=2, rowspan=5, padx=(0, 24))

        self._scan_btn = ctk.CTkButton(
            btn_box,
            text="⚡ Fast Live Scan",
            font=ctk.CTkFont(size=13, weight="bold"),
            fg_color=C["accent"],
            hover_color="#00b896",
            text_color="#0d1117",
            corner_radius=8,
            width=150,
            height=36,
            command=self._on_scan,
        )
        self._scan_btn.pack(pady=(0, 6))

        self._cancel_btn = ctk.CTkButton(
            btn_box,
            text="Cancel",
            font=ctk.CTkFont(size=12),
            fg_color=C["card"],
            hover_color=C["border"],
            text_color=C["muted"],
            corner_radius=8,
            width=150,
            height=28,
            state="disabled",
            command=self._on_cancel_scan,
        )
        self._cancel_btn.pack()

        # ── Risk Meter (right side) ──────────────────────────────────────
        self._build_risk_meter(row=header_row + 2)

        # ── Stat tiles row ───────────────────────────────────────────────
        tiles_row = ctk.CTkFrame(self, fg_color="transparent")
        tiles_row.grid(row=header_row + 3, column=0, columnspan=2, sticky="new", padx=32, pady=18)
        tiles_row.grid_columnconfigure((0, 1, 2, 3), weight=1, uniform="tile")

        self._tile_scans   = self._make_tile(tiles_row, "Scans Today",    "0",  C["accent2"],  0)
        self._tile_threats = self._make_tile(tiles_row, "Threats Found",  "0",  C["red"],      1)
        self._tile_blocked = self._make_tile(tiles_row, "Blocked",        "0",  C["green"],    2)
        self._tile_uptime  = self._make_tile(tiles_row, "Guard Uptime",   "0m", C["yellow"],   3)

        # ── Recent activity label ─────────────────────────────────────────
        ctk.CTkLabel(
            self,
            text="Recent Activity",
            font=ctk.CTkFont(size=15, weight="bold"),
            text_color=C["white"],
            anchor="w",
        ).grid(row=header_row + 4, column=0, columnspan=2, sticky="w", padx=32, pady=(4, 8))

        # ── Activity feed ────────────────────────────────────────────────
        feed = ctk.CTkFrame(
            self,
            fg_color=C["panel"],
            corner_radius=12,
            border_width=1,
            border_color=C["border"],
        )
        feed.grid(row=header_row + 5, column=0, columnspan=2, sticky="nsew", padx=32, pady=(0, 24))
        self.grid_rowconfigure(header_row + 5, weight=1)

        self._feed_placeholder = ctk.CTkLabel(
            feed,
            text="No recent activity.\nRun a scan or wait for the background guard to report.",
            font=ctk.CTkFont(size=13),
            text_color=C["muted"],
            justify="center",
        )
        self._feed_placeholder.place(relx=0.5, rely=0.5, anchor="center")
        self._feed_frame = feed

        # Check for automated debug scans
        self.after(500, self._check_auto_scan)

    def _check_auto_scan(self) -> None:
        """Trigger sequential scans if SENTINELML_DEBUG_AUTOSCANS is set."""
        import os
        try:
            target = int(os.environ.get("SENTINELML_DEBUG_AUTOSCANS", "0"))
        except (ValueError, TypeError):
            target = 0
        if target > 0:
            if not hasattr(self, "_auto_scan_count"):
                self._auto_scan_count = 0
            if self._auto_scan_count < target:
                self._auto_scan_count += 1
                log.info("SENTINELML_DEBUG_AUTOSCANS: Automatically initiating scan %d/%d via GUI", self._auto_scan_count, target)
                self._on_scan()
    
    def _build_risk_meter(self, row: int = 1) -> None:
        """Build the large 0-100% Risk Gauge panel."""
        import tkinter as tk
        risk_frame = ctk.CTkFrame(
            self,
            fg_color=C["panel"],
            corner_radius=14,
            border_width=1,
            border_color=C["border"],
            width=250,
        )
        risk_frame.grid(row=row, column=1, sticky="ns", padx=(0, 32), pady=(18, 0))
        risk_frame.grid_propagate(False)

        ctk.CTkLabel(
            risk_frame,
            text="LIVE RISK GAUGE (0–100%)",
            font=ctk.CTkFont(size=10, weight="bold"),
            text_color=C["muted"],
        ).pack(pady=(12, 2))

        self._gauge_canvas = tk.Canvas(
            risk_frame, width=210, height=112, bg=C["panel"], highlightthickness=0
        )
        self._gauge_canvas.pack(pady=(0, 2))

        # Primary percentage readout
        self._risk_score_label = ctk.CTkLabel(
            risk_frame,
            text="0%",
            font=ctk.CTkFont(size=32, weight="bold"),
            text_color=C["green"],
        )
        self._risk_score_label.pack(pady=(0, 2))

        # Progress bar mirror
        self._risk_progress = ctk.CTkProgressBar(
            risk_frame,
            width=185,
            height=8,
            corner_radius=4,
            progress_color=C["green"],
        )
        self._risk_progress.pack(pady=(2, 6))
        self._risk_progress.set(0.0)

        # Risk classification & active engine badge
        self._risk_level_label = ctk.CTkLabel(
            risk_frame,
            text="READY",
            font=ctk.CTkFont(size=13, weight="bold"),
            text_color=C["green"],
        )
        self._risk_level_label.pack(pady=(0, 2))

        self._risk_engine_badge = ctk.CTkLabel(
            risk_frame,
            text="Run scan for live score",
            font=ctk.CTkFont(size=10),
            text_color=C["muted"],
        )
        self._risk_engine_badge.pack(pady=(0, 10))
        self._draw_gauge_arc(0.0, C["green"], available=True)

    def _draw_gauge_arc(self, percent: float | None, color: str, available: bool = True) -> None:
        """Render 180-degree semicircular risk gauge (0-100%) on canvas."""
        cv = getattr(self, "_gauge_canvas", None)
        if cv is None:
            return
        cv.delete("all")
        x0, y0, x1, y1 = 22, 14, 188, 178
        cv.create_arc(x0, y0, x1, y1, start=0, extent=180, style="arc", outline="#1e293b", width=16)
        if available and percent is not None:
            clamped = max(0.0, min(100.0, float(percent)))
            sweep = (clamped / 100.0) * 180.0
            if sweep > 0.5:
                cv.create_arc(
                    x0, y0, x1, y1,
                    start=180.0 - sweep,
                    extent=sweep,
                    style="arc",
                    outline=color,
                    width=16,
                )
        cv.create_text(22, 103, text="0%", fill=C["muted"], font=("Consolas", 9, "bold"))
        cv.create_text(105, 16, text="50%", fill=C["muted"], font=("Consolas", 8))
        cv.create_text(188, 103, text="100%", fill=C["muted"], font=("Consolas", 9, "bold"))

    def _set_risk_gauge(
        self,
        *,
        percent: float | None,
        classification: str,
        engine_label: str,
        color: str,
    ) -> None:
        """Update gauge canvas, percentage text, classification, and engine sub-label."""
        if percent is None:
            self._risk_score_label.configure(text="N/A", text_color=color)
            self._risk_progress.configure(progress_color=color)
            self._risk_progress.set(0.0)
            self._draw_gauge_arc(None, color, available=False)
        else:
            clamped = max(0.0, min(100.0, float(percent)))
            text_val = f"{round(clamped):.0f}%" if abs(clamped - round(clamped)) < 0.05 else f"{clamped:.1f}%"
            self._risk_score_label.configure(text=text_val, text_color=color)
            self._risk_progress.configure(progress_color=color)
            self._risk_progress.set(clamped / 100.0)
            self._draw_gauge_arc(clamped, color, available=True)

        self._risk_level_label.configure(text=classification, text_color=color)
        if hasattr(self, "_risk_engine_badge"):
            self._risk_engine_badge.configure(text=engine_label, text_color=C["muted"])

    def _update_telemetry_strip(self, scan_result, engine_override: str | None = None) -> None:
        """Update the 4-pill scan telemetry bar (files, processes, duration, engine)."""
        if not hasattr(self, "_meta_files_lbl"):
            return
        if not scan_result:
            self._meta_files_lbl.configure(text="Files scanned: —")
            self._meta_procs_lbl.configure(text="Processes inspected: —")
            self._meta_dur_lbl.configure(text="Duration: —")
            self._meta_engine_lbl.configure(text=f"Engine: {engine_override or 'Standby'}")
            return
        files = int(getattr(scan_result, "files_inspected", 0) or 0)
        procs = int(getattr(scan_result, "processes_analyzed", 0) or 0)
        vis = getattr(scan_result, "visibility", None) or {}
        inspected = int(vis.get("inspected", 0) or 0)
        total = int(vis.get("total", procs) or procs)
        proc_txt = f"{inspected:,}/{total:,}" if (total > 0 and inspected > 0 and not getattr(scan_result, "simulated", False)) else f"{procs:,}"
        dur = float(getattr(scan_result, "elapsed_seconds", 0.0) or 0.0)
        eng_name = engine_override or str(getattr(scan_result, "detection_engine", "None") or "None")
        self._meta_files_lbl.configure(text=f"Files scanned: {files:,}")
        self._meta_procs_lbl.configure(text=f"Processes inspected: {proc_txt}")
        self._meta_dur_lbl.configure(text=f"Duration: {dur:.1f}s")
        self._meta_engine_lbl.configure(text=f"Engine: {eng_name}")

    # ── Helpers ───────────────────────────────────────────────────────────
    @staticmethod
    def _make_tile(
        parent, label: str, value: str, accent: str, col: int
    ) -> ctk.CTkLabel:
        """Create a stat tile and return the value label (so it can be updated)."""
        card = ctk.CTkFrame(
            parent,
            fg_color=C["panel"],
            corner_radius=12,
            border_width=1,
            border_color=C["border"],
        )
        card.grid(row=0, column=col, padx=(0, 14) if col < 3 else 0, sticky="ew")

        ctk.CTkLabel(
            card,
            text=label,
            font=ctk.CTkFont(size=11),
            text_color=C["muted"],
        ).pack(anchor="w", padx=18, pady=(16, 2))

        val_lbl = ctk.CTkLabel(
            card,
            text=value,
            font=ctk.CTkFont(size=28, weight="bold"),
            text_color=accent,
        )
        val_lbl.pack(anchor="w", padx=18, pady=(0, 16))
        return val_lbl

    # ── Event handlers ────────────────────────────────────────────────────
    def _close_visualizer(self):
        if getattr(self, "visualizer", None):
            self.visualizer.place_forget()
            self.visualizer = None

    def _render_feed_text(self, text: str) -> None:
        """Render diagnostic/activity summary text inside the Recent Activity card."""
        if not hasattr(self, "_feed_frame"):
            return
        for w in self._feed_frame.winfo_children():
            w.destroy()
        box = ctk.CTkTextbox(
            self._feed_frame,
            font=ctk.CTkFont(family="Consolas", size=11),
            fg_color=C["panel"],
            text_color=C["white"],
            wrap="word",
        )
        box.pack(fill="both", expand=True, padx=10, pady=10)
        box.insert("1.0", text)
        box.configure(state="disabled")

    def _on_scan(self) -> None:
        """Triggered by Fast Live Scan button. Runs scanner + ML in background thread."""
        if self._scanning:
            log.warning("Scan already in progress")
            return

        log.info("User initiated Fast Live Scan")
        self._scanning = True
        self._cancel_event.clear()

        # Drain any residual items from queue
        while not self._scan_queue.empty():
            try:
                self._scan_queue.get_nowait()
            except queue.Empty:
                break

        self._scan_btn.configure(text="⚡ Scanning…", state="disabled")
        self._cancel_btn.configure(text="Cancel", state="normal")
        self._scan_start_perf = time.perf_counter()
        self._current_phase_text = "Starting scan…"
        self._scan_phase_lbl.configure(text="Starting scan…  (0.0s)")
        self._scan_progress_bar.configure(mode="indeterminate")
        self._scan_progress_bar.start()

        self.visualizer = ScanVisualizer(self, on_close=self._close_visualizer)
        self.visualizer.place(relx=0, rely=0, relwidth=1, relheight=1)

        # Run scan in background thread to keep GUI responsive
        self._scan_thread = threading.Thread(target=self._run_scan_thread, daemon=True, name="ScanThread")
        self._scan_thread.start()

        # Start lightweight elapsed-time ticker (200 ms) so UI never looks frozen
        self.after(200, self._tick_scan_elapsed)

        # Debug instrumentation when SENTINELML_DEBUG=1
        import os
        self._debug_enabled = (os.environ.get("SENTINELML_DEBUG") == "1")
        if self._debug_enabled:
            self._hb_intervals = []
            self._last_hb_time = time.perf_counter()
            self._label_updates = {}
            self._last_label_update_time = {}
            self._max_label_gap = {}
            self._phase_times = {}
            self._current_active_phase = "Filesystem"
            self._phase_start_time = time.time()
            self.after(50, self._debug_heartbeat)

        # Start polling queue from main thread
        self.after(50, self._poll_scan_queue)

    def _tick_scan_elapsed(self) -> None:
        """Keep live elapsed time and phase visible on the main thread while scanning."""
        if self._scanning:
            elapsed = time.perf_counter() - getattr(self, "_scan_start_perf", time.perf_counter())
            phase_txt = getattr(self, "_current_phase_text", "Scanning…")
            self._scan_phase_lbl.configure(text=f"{phase_txt}  ({elapsed:.1f}s)")
            self.after(200, self._tick_scan_elapsed)

    def _debug_heartbeat(self) -> None:
        """Measure main-thread Tkinter timer tick intervals (only when SENTINELML_DEBUG=1)."""
        if getattr(self, "_debug_enabled", False) and self._scanning:
            now = time.perf_counter()
            dt_ms = (now - self._last_hb_time) * 1000.0
            self._hb_intervals.append(dt_ms)
            self._last_hb_time = now
            self.after(50, self._debug_heartbeat)

    def _on_cancel_scan(self) -> None:
        """Triggered by Cancel button."""
        log.info("Scan cancellation requested by user")
        self.cancel_scan()

    def cancel_scan(self) -> None:
        """Cancel running scan if any."""
        if self._scanning:
            self._cancel_event.set()
            self._cancel_btn.configure(text="Cancelling…", state="disabled")
            if self._engine:
                self._engine.cancel()

    def _poll_scan_queue(self) -> None:
        """Poll scan results from worker thread via queue. Runs strictly on main thread."""
        try:
            latest_progress = None
            while not self._scan_queue.empty():
                item = self._scan_queue.get_nowait()
                msg_type = item[0]
                args = item[1:]
                if msg_type == "progress":
                    latest_progress = args[0]
                elif msg_type == "complete":
                    threat_level, prob, scan_result = args
                    self._on_scan_complete(threat_level, prob, scan_result)
                elif msg_type == "ood":
                    prob, scan_result = args
                    self._on_scan_ood(prob, scan_result)
                elif msg_type == "cancelled":
                    scan_result = args[0] if args else None
                    self._on_scan_cancelled(scan_result)
                elif msg_type == "error":
                    err_msg = args[0]
                    scan_result = args[1] if len(args) > 1 else None
                    self._on_scan_error(err_msg, scan_result)

            if latest_progress is not None and self._scanning:
                self._update_scan_progress(latest_progress)
        except Exception as e:
            log.warning("Error in _poll_scan_queue: %s", e)

        if self._scanning:
            self.after(50, self._poll_scan_queue)

    def _stop_scan_ui(self) -> None:
        """Reset scan UI state after completion, cancellation, or error."""
        self._scanning = False
        self._scan_btn.configure(text="⚡ Fast Live Scan", state="normal")
        self._cancel_btn.configure(text="Cancel", state="disabled")
        self._scan_progress_bar.stop()
        self._scan_phase_lbl.configure(text="")

    def _run_scan_thread(self) -> None:
        """Background thread for scanning. ONLY puts messages on self._scan_queue."""
        try:
            log.info("Scan thread started")
            from scanner.scan_engine import ScanEngine, ScanType, ScanState

            self._engine = ScanEngine()

            def progress_update(scan_result):
                self._scan_queue.put(("progress", scan_result))

            log.info("Executing QUICK scan...")
            result = self._engine.scan(
                ScanType.QUICK,
                progress_callback=progress_update,
                cancel_event=self._cancel_event,
            )

            if self._cancel_event.is_set() or result.state == ScanState.CANCELLED:
                log.info("Scan was cancelled by user")
                self._scan_queue.put(("cancelled", result))
                return

            if result.state == ScanState.OUT_OF_DISTRIBUTION:
                log.warning(
                    "Scan completed with OUT_OF_DISTRIBUTION warning: raw prob=%.4f (%s)",
                    result.ml_probability,
                    getattr(result, "raw_threat_level", "UNKNOWN"),
                )
                self._scan_queue.put(("ood", result.ml_probability, result))
                return

            if not result.was_successful():
                log.error(
                    "Scan failed or incomplete: state=%s, error=%s",
                    result.state.value,
                    result.error_message,
                )
                self._scan_queue.put(("error", result.error_message or "Scan incomplete", result))
                return

            self._scan_queue.put(("complete", result.threat_level, result.ml_probability, result))

        except Exception as e:
            log.error("Scan thread failed: %s", e, exc_info=True)
            self._scan_queue.put(("error", str(e), None))
    
    def _update_scan_progress(self, scan_result) -> None:
        """Update GUI with real-time scan progress (called from main thread)."""
        try:
            if getattr(self, "visualizer", None):
                self.visualizer.update_progress(scan_result)
                
            state_name = scan_result.state.value.upper().replace("_", " ")
            progress_text = f"{state_name}: "
            
            if scan_result.files_inspected > 0:
                progress_text += f"{scan_result.files_inspected} files, "
            if scan_result.directories_inspected > 0:
                progress_text += f"{scan_result.directories_inspected} dirs, "
            if scan_result.processes_analyzed > 0:
                progress_text += f"{scan_result.processes_analyzed} processes"
            
            self._status_desc.configure(text=progress_text, text_color=C["muted"])

            if hasattr(scan_result, "phase_progress") and scan_result.phase_progress:
                self._current_phase_text = scan_result.phase_progress
            elif hasattr(scan_result, "current_phase") and scan_result.current_phase:
                self._current_phase_text = f"Phase: {scan_result.current_phase}"
            else:
                self._current_phase_text = f"Phase: {state_name}"
            elapsed = time.perf_counter() - getattr(self, "_scan_start_perf", time.perf_counter())
            self._scan_phase_lbl.configure(text=f"{self._current_phase_text}  ({elapsed:.1f}s)")
            
            # Debug tracking when SENTINELML_DEBUG=1
            if getattr(self, "_debug_enabled", False):
                now = time.time()
                cur_phase = getattr(scan_result, "current_phase", "") or "Filesystem"
                if cur_phase != getattr(self, "_current_active_phase", ""):
                    if self._current_active_phase:
                        self._phase_times[self._current_active_phase] = now - self._phase_start_time
                    self._current_active_phase = cur_phase
                    self._phase_start_time = now

                self._label_updates[cur_phase] = self._label_updates.get(cur_phase, 0) + 1
                if cur_phase in self._last_label_update_time:
                    gap_ms = (now - self._last_label_update_time[cur_phase]) * 1000.0
                    if gap_ms > self._max_label_gap.get(cur_phase, 0.0):
                        self._max_label_gap[cur_phase] = gap_ms
                self._last_label_update_time[cur_phase] = now
            
            if hasattr(self, 'core'):
                state_upper = scan_result.state.value.upper()
                if state_upper in ("SCANNING", "ANALYZING"):
                    self.core.update_data(scan_result)
                    self.core.set_state(state_upper)
            
        except Exception as e:
            log.warning("Failed to update progress: %s", e)

    def _on_scan_cancelled(self, scan_result=None) -> None:
        """Called when scan was cancelled by the user."""
        self._stop_scan_ui()
        if getattr(self, "visualizer", None):
            self.visualizer.on_complete("CANCELLED", 0.0, scan_result)
        
        # Do NOT overwrite a persistent error state if the previous state was error
        current_title = self._status_title.cget("text")
        if current_title not in ("SCAN INCOMPLETE", "SCAN ERROR"):
            self._status_dot.configure(text_color=C["yellow"])
            self._status_title.configure(text="SCAN CANCELLED", text_color=C["yellow"])
            self._status_subtitle.configure(text="")
            self._status_subtitle.grid_remove()
            self._status_desc.configure(
                text="Scan was cancelled by user. No security classification was made.",
                text_color=C["muted"]
            )
            # Update risk meter to reflect incomplete/cancelled status (ML prediction unavailable -> N/A)
            self._set_risk_gauge(
                percent=None,
                classification="CANCELLED",
                engine_label="Scan Cancelled",
                color=C["yellow"],
            )
            self._update_telemetry_strip(scan_result, engine_override="Cancelled")
        else:
            self._status_desc.configure(
                text="Scan cancelled. Previous scan error state retained.",
                text_color=C["red"]
            )
        log.info("Scan cancellation handled in GUI")
    
    def _on_scan_complete(self, threat_level: str, probability: float, scan_result=None) -> None:
        """Called from main thread when scan completes successfully."""
        self._stop_scan_ui()
        if getattr(self, "visualizer", None):
            self.visualizer.on_complete(threat_level, probability, scan_result)
        self._scans_completed += 1
        if threat_level != "SAFE":
            self._threats_found += 1

        is_sim = bool(scan_result and getattr(scan_result, "simulated", False))

        if scan_result:
            self._last_scan_result = scan_result
            if is_sim:
                self._visibility_banner.grid_remove()
                self._sim_banner_lbl.configure(
                    text=f"⚠️ SIMULATED TELEMETRY RESULT — Source: {getattr(scan_result, 'external_source', 'demo/fake_ransomware.py')} | Isolated to alerts_demo.json"
                )
                self._sim_banner.grid()
            else:
                if not getattr(self, "_is_demo", False):
                    self._sim_banner.grid_remove()
                # Check visibility metadata and update banner (real scans only)
                if hasattr(scan_result, "visibility") and isinstance(scan_result.visibility, dict):
                    denied = scan_result.visibility.get("denied", 0)
                    total = scan_result.visibility.get("total", 0)
                    if not scan_result.visibility.get("is_admin", False) and denied > 0:
                        self._visibility_label.configure(
                            text=f"⚠️ Limited visibility: {denied} of {total} processes could not be inspected."
                        )
                        self._visibility_banner.grid()
        
        # Update threat status & gauge
        self.update_threat_status(threat_level, probability)
        self._update_telemetry_strip(scan_result)
        if is_sim and scan_result:
            scenario_title = getattr(scan_result, "scenario_title", "External Simulation")
            dur = float(getattr(scan_result, "elapsed_seconds", 0.0))
            inf_ms = float(getattr(scan_result, "inference_ms", 0.0))
            sim_color = C["green"] if threat_level == "SAFE" else (C["yellow"] if threat_level == "WARNING" else C["red"])
            self._status_title.configure(text=f"SIMULATED: {threat_level}")
            self._status_subtitle.configure(text=scenario_title, text_color=C["white"])
            self._status_subtitle.grid()
            self._status_desc.configure(
                text=f"[SIMULATED] ML Probability: {probability*100:.1f}% | Inference: {inf_ms:.1f} ms | Alerts isolated to alerts_demo.json",
                text_color=C["white"],
            )
            self._set_risk_gauge(
                percent=probability * 100.0,
                classification=f"SIM {threat_level}",
                engine_label="ML Probability (Simulated)",
                color=sim_color,
            )
            from ml.predictor import FEATURE_NAMES
            feats = getattr(scan_result, "_features", None)
            lines = [
                f"[SIMULATED EXTERNAL TELEMETRY] {scenario_title}",
                f"Verdict: {threat_level}  |  Ransomware risk score: {probability*100:.1f}%  |  Inference: {inf_ms:.1f} ms (Total: {dur:.2f}s)",
                f"Synthetic processes: {getattr(scan_result, 'processes_analyzed', 0):,}  |  Synthetic files: {getattr(scan_result, 'files_inspected', 0):,}",
                f"Demonstration Guidance (Simulated): Alert isolated in alerts_demo.json (real alerts.json untouched)",
                "",
            ]
            if feats is not None and hasattr(feats, "shape") and feats.shape == (1, 19):
                lines.append("Evaluated 19-Feature Vector (Synthetic):")
                for n, v in zip(FEATURE_NAMES, feats[0].tolist()):
                    lines.append(f"  {n:<28}: {v:.2f}")
            self._render_feed_text("\n".join(lines))
        elif scan_result:
            dur = float(getattr(scan_result, "elapsed_seconds", 0.0))
            inf_ms = float(getattr(scan_result, "inference_ms", 0.0))
            self._render_feed_text(
                f"Live Behavioural Assessment: {getattr(scan_result, 'behavioral_assessment', {}).get('verdict', 'Completed')}\n"
                f"ML Classification (Reliable): {threat_level} (Ransomware risk score: {probability*100:.1f}%) in {dur:.2f}s (inference {inf_ms:.1f} ms).\n"
                f"Processes analyzed: {getattr(scan_result, 'processes_analyzed', 0)}, "
                f"Files inspected: {getattr(scan_result, 'files_inspected', 0)}."
            )
        
        # Update scan counter
        self.update_stats(scans=self._scans_completed, threats=self._threats_found)
        
        # Log scan statistics if available
        if scan_result and hasattr(scan_result, 'files_inspected'):
            log.info("Scan stats: %d files, %d dirs, %d processes, %.2fs",
                    scan_result.files_inspected,
                    scan_result.directories_inspected,
                    scan_result.processes_analyzed,
                    scan_result.elapsed_seconds)
        
        # Generate alert if threat detected
        if threat_level != "SAFE":
            self._generate_scan_alert(threat_level, probability, scan_result)
        
        # Log debug metrics when SENTINELML_DEBUG=1 and handle automated sequential scans
        self._finalize_debug_and_autoscans(threat_level, probability)

    def _finalize_debug_and_autoscans(self, threat_level: str, probability: float) -> None:
        """Record SENTINELML_DEBUG metrics and advance SENTINELML_DEBUG_AUTOSCANS if enabled."""
        if getattr(self, "_debug_enabled", False):
            now = time.time()
            if getattr(self, "_current_active_phase", ""):
                self._phase_times[self._current_active_phase] = now - self._phase_start_time
            import json
            import numpy as np
            from utils.paths import user_data_dir
            arr = np.array(self._hb_intervals[2:]) if len(self._hb_intervals) > 2 else np.array([50.0])
            hb_stats = {
                "period_ms": 50,
                "count": int(len(arr)),
                "mean_ms": float(np.mean(arr)),
                "p95_ms": float(np.percentile(arr, 95)),
                "max_ms": float(np.max(arr))
            }
            last_sr = getattr(self, "_last_scan_result", None)
            beh_meta = (getattr(last_sr, "behavioral_assessment", None) or {}) if last_sr else {}
            debug_summary = {
                "scan_number": self._scans_completed,
                "threat_level": threat_level,
                "probability": float(probability),
                "primary_risk_percent": getattr(last_sr, "primary_risk_percent", None) if last_sr else None,
                "primary_risk_label": getattr(last_sr, "primary_risk_label", None) if last_sr else None,
                "primary_classification": getattr(last_sr, "primary_classification", None) if last_sr else None,
                "detection_engine": getattr(last_sr, "detection_engine", None) if last_sr else None,
                "behavioral_verdict": beh_meta.get("verdict"),
                "behavioral_status": beh_meta.get("status_code"),
                "behavioral_risk_percent": beh_meta.get("behavioral_risk_percent"),
                "ml_reliability": getattr(last_sr, "ml_reliability", None),
                "status_title": self._status_title.cget("text"),
                "status_subtitle": self._status_subtitle.cget("text"),
                "risk_score_label": self._risk_score_label.cget("text"),
                "risk_level_label": self._risk_level_label.cget("text"),
                "phase_times_s": self._phase_times,
                "label_updates": self._label_updates,
                "max_label_gaps_ms": self._max_label_gap,
                "heartbeat": hb_stats
            }
            log.info("SENTINELML_DEBUG_METRICS: %s", json.dumps(debug_summary))
            try:
                metrics_file = user_data_dir() / "scan_debug_stats.jsonl"
                with open(metrics_file, "a", encoding="utf-8") as f:
                    f.write(json.dumps(debug_summary) + "\n")
            except Exception as e:
                log.warning("Failed to save debug scan metrics: %s", e)

        log.info("Scan results displayed to user")

        import os
        try:
            target = int(os.environ.get("SENTINELML_DEBUG_AUTOSCANS", "0"))
        except (ValueError, TypeError):
            target = 0
        if target > 0 and hasattr(self, "_auto_scan_count"):
            if self._auto_scan_count < target:
                self.after(1000, self._check_auto_scan)
            else:
                log.info("SENTINELML_DEBUG_AUTOSCANS: Completed all %d scans. Closing window.", target)
                self.after(1500, self.winfo_toplevel().destroy)
    
    def _generate_scan_alert(self, threat_level: str, probability: float, scan_result=None) -> None:
        """Generate alert when threat is detected."""
        try:
            from alerts.alert_manager import get_alert_manager
            
            is_sim = bool(scan_result and getattr(scan_result, "simulated", False)) or getattr(self, "_is_demo", False)
            manager = get_alert_manager(simulated=is_sim)

            severity_map = {
                "CRITICAL": "CRITICAL",
                "WARNING": "HIGH",
            }
            
            title_map = {
                "CRITICAL": "[SIMULATION] ⚠ RANSOMWARE DETECTED" if is_sim else "⚠ RANSOMWARE DETECTED",
                "WARNING": "[SIMULATION] Suspicious Activity Detected" if is_sim else "Suspicious Activity Detected",
            }
            
            # Build detailed message with scan statistics (never misrepresent unavailable ML as 0%)
            ml_reliable = (not scan_result) or (getattr(scan_result, "ml_executed", False) and not getattr(scan_result, "ood_detected", False))
            if scan_result and hasattr(scan_result, 'files_inspected'):
                evidence = f"Scanned {scan_result.files_inspected} files, {scan_result.directories_inspected} directories, and {scan_result.processes_analyzed} processes. "
                if scan_result.suspicious_files:
                    evidence += f"Found {len(scan_result.suspicious_files)} suspicious files. "
                if ml_reliable:
                    message = f"{title_map.get(threat_level)} — ransomware risk score: {probability*100:.1f}%. {evidence}"
                else:
                    message = f"{title_map.get(threat_level)} (Verified Behavioural Findings; ML: N/A Unreliable/OOD). {evidence}"
            else:
                if ml_reliable:
                    message_map = {
                        "CRITICAL": f"Critical threat detected (ransomware risk score: {probability*100:.1f}%). Immediate action required.",
                        "WARNING": f"Suspicious behavior detected (ransomware risk score: {probability*100:.1f}%). Review recommended.",
                    }
                    message = message_map.get(threat_level, f"Threat level: {threat_level}")
                else:
                    message = f"{threat_level} detected via live behavioural checks (ML: N/A Unreliable/OOD)."
            
            metadata = {
                "threat_level": threat_level,
                "probability": probability if ml_reliable else None,
                "ml_status": "RELIABLE" if ml_reliable else getattr(scan_result, "ml_reliability", "UNAVAILABLE"),
                "scan_id": self._scans_completed,
                "simulated": is_sim,
            }
            if is_sim and scan_result:
                metadata["scenario"] = getattr(scan_result, "scenario_key", "demo")
            
            # Add scan statistics to metadata
            if scan_result:
                metadata["files_scanned"] = getattr(scan_result, 'files_inspected', 0)
                metadata["dirs_scanned"] = getattr(scan_result, 'directories_inspected', 0)
                metadata["processes_scanned"] = getattr(scan_result, 'processes_analyzed', 0)
                metadata["elapsed_seconds"] = getattr(scan_result, 'elapsed_seconds', 0)
                if hasattr(scan_result, 'suspicious_files') and scan_result.suspicious_files:
                    metadata["suspicious_file_count"] = len(scan_result.suspicious_files)
            
            alert_source = "Demo Simulator" if is_sim else ("Behavioural Assessor" if not ml_reliable else "Fast Live Scan")
            manager.add_alert(
                severity=severity_map.get(threat_level, "MEDIUM"),
                category="scanner",
                title=title_map.get(threat_level, "Threat Detected"),
                message=message,
                source=alert_source,
                metadata=metadata
            )
            
            log.info("Alert generated for threat level: %s", threat_level)
            
        except Exception as e:
            log.error("Failed to generate alert: %s", e)
    
    def _on_scan_error(self, error_msg: str, scan_result=None) -> None:
        """Called from main thread when scan fails - CRITICAL: NEVER show SAFE after error."""
        self._stop_scan_ui()
        if getattr(self, "visualizer", None):
            self.visualizer.on_complete("ERROR", 0.0, scan_result, error=error_msg)
        if scan_result:
            self._last_scan_result = scan_result
        
        log.error("⚠️ CRITICAL: Scan failed: %s", error_msg)
        
        # **SECURITY-CRITICAL: Display SCAN INCOMPLETE state, NOT SAFE**
        self._status_dot.configure(text_color=C["orange"])
        self._status_title.configure(text="SCAN INCOMPLETE", text_color=C["orange"])
        self._status_subtitle.configure(text="Scan failed — Inconclusive.", text_color=C["red"])
        self._status_subtitle.grid()
        self._status_desc.configure(
            text=f"⚠️ Analysis failed: {error_msg}. ML Prediction: N/A (Unavailable).",
            text_color=C["red"]
        )
        
        # Update risk meter to show unavailable state (N/A, never 0%)
        self._set_risk_gauge(
            percent=None,
            classification="INCONCLUSIVE",
            engine_label="Unavailable (Scan Incomplete)",
            color=C["orange"],
        )
        self._update_telemetry_strip(scan_result, engine_override="Inconclusive (Incomplete)")
        
        # DO NOT reset to SAFE after timeout - error state must persist
        # User must run a successful scan to get security classification

    def _on_scan_ood(self, probability: float, scan_result=None) -> None:
        """Called when live telemetry falls outside training distribution (Phase 6D).

        Preserves the raw model probability for diagnostics without presenting an
        unvalidated score as a confirmed infection or classifying the host as SAFE.
        """
        self._stop_scan_ui()
        if getattr(self, "visualizer", None):
            self.visualizer.on_complete("UNRELIABLE_OOD", probability, scan_result)

        self._scans_completed += 1
        if scan_result:
            self._last_scan_result = scan_result
            if not getattr(self, "_is_demo", False) and not getattr(scan_result, "simulated", False):
                self._sim_banner.grid_remove()
            if hasattr(scan_result, "visibility") and isinstance(scan_result.visibility, dict):
                denied = scan_result.visibility.get("denied", 0)
                total = scan_result.visibility.get("total", 0)
                if not scan_result.visibility.get("is_admin", False) and denied > 0:
                    self._visibility_label.configure(
                        text=f"⚠️ Limited visibility: {denied} of {total} processes could not be inspected."
                    )
                    self._visibility_banner.grid()

        self._threat_level = "UNRELIABLE_OOD"
        self._risk_score = probability
        percent = int(probability * 100)

        beh = getattr(scan_result, "behavioral_assessment", None) or {}
        beh_verdict = str(beh.get("verdict", "Inconclusive."))
        beh_code = str(beh.get("status_code", "INCONCLUSIVE"))
        beh_summary = str(beh.get("summary", "Insufficient verified live telemetry."))
        beh_caveat = str(beh.get("caveat", "Not a guarantee that the system is safe."))
        beh_pct = beh.get("behavioral_risk_percent")
        beh_cls = str(beh.get("risk_classification", "INCONCLUSIVE"))
        beh_avail = bool(beh.get("sufficient_evidence", False)) and (beh_pct is not None)
        eng_name = str(getattr(scan_result, "detection_engine", "Behavioural Risk Engine (Live)"))

        if beh_code == "HIGH_RISK":
            beh_color = C["red"]
            headline_title = beh_verdict
            sub_title = "Verified live behavioural findings require immediate review."
        elif beh_code == "SUSPICIOUS":
            beh_color = C["orange"]
            headline_title = beh_verdict
            sub_title = "Verified live behavioural findings detected."
        elif beh_code == "INCONCLUSIVE" or not beh_avail:
            beh_color = C["orange"]
            headline_title = "SCAN INCOMPLETE"
            sub_title = "Inconclusive."
        else:
            beh_color = C["green"]
            headline_title = "SCAN COMPLETED"
            sub_title = "No suspicious indicators observed."

        self._status_dot.configure(text_color=beh_color)
        self._status_title.configure(text=headline_title, text_color=beh_color)
        self._status_subtitle.configure(text=sub_title, text_color=C["white"])
        self._status_subtitle.grid()
        self._status_desc.configure(
            text=(
                f"{beh_summary} ({beh_caveat})\n"
                f"Engine: {eng_name}  |  ML Reliability: Out-of-Distribution (Excluded from primary score — see Advanced Diagnostics)"
            ),
            text_color=C["muted"],
        )

        # Update 0-100% Risk Gauge with Behavioural Risk Score (NEVER label as ML probability; N/A if inconclusive)
        if beh_avail:
            self._set_risk_gauge(
                percent=float(beh_pct),
                classification=beh_cls,
                engine_label="Behavioural Risk Score",
                color=beh_color,
            )
        else:
            self._set_risk_gauge(
                percent=None,
                classification="INCONCLUSIVE",
                engine_label="Insufficient Evidence",
                color=C["orange"],
            )
        self._update_telemetry_strip(scan_result)

        if beh_code in ("HIGH_RISK", "SUSPICIOUS"):
            self._threats_found += 1
            self._generate_scan_alert(
                "CRITICAL" if beh_code == "HIGH_RISK" else "WARNING",
                float(beh_pct or 0.0) / 100.0,
                scan_result,
            )

        self.update_stats(scans=self._scans_completed, threats=self._threats_found)

        # Populate Recent Activity panel with Behavioural Risk Breakdown + collapsible Advanced Diagnostics
        if hasattr(self, "_feed_frame") and not getattr(self, "_is_demo", False):
            for w in self._feed_frame.winfo_children():
                w.destroy()
            ood = getattr(scan_result, "ood_details", {}) or {}
            ood_feats = ood.get("ood_features", [])
            verified_obs = beh.get("verified_observations", []) or []
            heuristics = beh.get("heuristic_estimates", []) or []
            breakdown = beh.get("risk_breakdown", []) or []

            score_line = f"{int(beh_pct)}% ({beh_cls})" if beh_avail else "N/A (Inconclusive)"
            lines = [
                f"=== PRIMARY ENGINE: {eng_name.upper()} ===",
                f"Behavioural Risk Score: {score_line}  |  Status: {headline_title}",
                f"Verification Coverage: {beh.get('checks_completed', 0)}/{beh.get('checks_total', 0)} checks | Files: {getattr(scan_result, 'files_inspected', 0):,} | Processes: {getattr(scan_result, 'processes_analyzed', 0):,} | Duration: {getattr(scan_result, 'elapsed_seconds', 0.0):.1f}s",
                f"Summary: {beh_summary}",
                f"Safety Notice: {beh_caveat}",
                "",
                "Behavioural Risk Score Contributions:",
            ]
            if breakdown:
                for item in breakdown:
                    lines.append(f"  +{item['points']:>2} pts  {item['indicator']} — {item['detail']}")
            else:
                lines.append("   +0 pts  Zero active or contextual risk indicators triggered.")

            lines.extend(["", "Verified Live Observations:"])
            for obs in verified_obs:
                tag = str(obs.get("severity", "info")).upper()
                lines.append(f"  [{tag}] {obs.get('label')}: {obs.get('detail')}")

            box = ctk.CTkTextbox(self._feed_frame, font=ctk.CTkFont(family="Consolas", size=11), fg_color=C["panel"], text_color=C["white"], wrap="word")
            box.pack(fill="both", expand=True, padx=10, pady=(10, 4))
            box.insert("1.0", "\n".join(lines))
            box.configure(state="disabled")

            adv_lines = [
                "=== ADVANCED DIAGNOSTICS (ML OOD DETAILS & SCORING WEIGHTS) ===",
                f"Primary Score Engine: {eng_name} (used because live 19-feature ML vector is Out-of-Distribution)",
                f"Diagnostic Raw ML Output (excluded from primary score): {probability*100:.1f}% ({getattr(scan_result, 'raw_threat_level', 'N/A')})",
                f"Distribution Shift: {ood.get('ood_count', 0)} features > 4σ (max={ood.get('max_abs_z', 0.0):.1f}σ)",
                f"Scoring Formula: {beh.get('scoring_formula', '')}",
                "",
                "Out-of-Distribution Feature Deviations:",
            ]
            for feat in ood_feats:
                adv_lines.append(
                    f"  • {feat['name']}: live={feat['value']:.1f} vs train={feat['train_mean']:.1f}±{feat['train_std']:.1f} ({feat['z_score']:+.1f}σ)"
                )
            adv_lines.extend(["", "Legacy Heuristic Estimates (0 pts — Excluded from Behavioural Risk Score):"])
            for h in heuristics:
                adv_lines.append(f"  [HEURISTIC] {h.get('name')}={h.get('value')} — {h.get('note')}")

            adv_box = ctk.CTkTextbox(self._feed_frame, font=ctk.CTkFont(family="Consolas", size=11), fg_color=C["bg"], text_color=C["muted"], height=130, wrap="word")
            adv_box.insert("1.0", "\n".join(adv_lines))
            adv_box.configure(state="disabled")

            adv_state = {"open": False}
            def _toggle_adv():
                adv_state["open"] = not adv_state["open"]
                if adv_state["open"]:
                    adv_box.pack(fill="x", padx=10, pady=(0, 8))
                    adv_btn.configure(text="▲ Hide Advanced Diagnostics (Raw ML Telemetry)")
                else:
                    adv_box.pack_forget()
                    adv_btn.configure(text="▼ Show Advanced Diagnostics (Raw ML Telemetry)")

            adv_btn = ctk.CTkButton(
                self._feed_frame,
                text="▼ Show Advanced Diagnostics (Raw ML Telemetry)",
                font=ctk.CTkFont(size=11, weight="bold"),
                fg_color=C["card"],
                hover_color=C["border"],
                text_color=C["muted"],
                height=26,
                command=_toggle_adv,
            )
            adv_btn.pack(fill="x", padx=10, pady=(0, 8))

        self._finalize_debug_and_autoscans("UNRELIABLE_OOD", probability)

    def _restart_as_admin(self) -> None:
        """Restart application with elevated administrator privileges."""
        log.info("Restarting application as administrator...")
        try:
            from utils.platform_utils import launch_elevated_process
            ret = launch_elevated_process()
            if ret > 32:
                log.info("Elevated process spawned successfully (code %d). Exiting current instance.", ret)
                top = self.winfo_toplevel()
                top.destroy()
                sys.exit(0)
            else:
                log.warning("Elevation request declined or cancelled by user (code %d)", ret)
                self._visibility_label.configure(
                    text="⚠️ Administrator restart cancelled. Continuing with standard user visibility."
                )
        except Exception as e:
            log.error("Failed to restart as administrator: %s", e)

    # ── Public API (called by main_window.py or scanner) ──────────────────
    def update_stats(
        self,
        scans: int | None = None,
        threats: int | None = None,
        blocked: int | None = None,
        uptime_s: int | None = None,
    ) -> None:
        """Update stat tiles cleanly (omitted args preserve existing counts)."""
        if uptime_s is not None:
            minutes = uptime_s // 60
            uptime_text = f"{minutes}m"
            if getattr(self, "_last_uptime_text", None) != uptime_text:
                self._tile_uptime.configure(text=uptime_text)
                self._last_uptime_text = uptime_text
        if scans is not None and scans != getattr(self, "_last_scans_text", None):
            self._tile_scans.configure(text=str(scans))
            self._last_scans_text = scans
        if threats is not None and threats != getattr(self, "_last_threats_text", None):
            self._tile_threats.configure(text=str(threats))
            self._last_threats_text = threats
        if blocked is not None and blocked != getattr(self, "_last_blocked_text", None):
            self._tile_blocked.configure(text=str(blocked))
            self._last_blocked_text = blocked
    
    def update_threat_status(self, level: str, probability: float = 0.0) -> None:
        """
        Update threat status display.
        
        Args:
            level: "SAFE", "WARNING", or "CRITICAL"
            probability: Threat probability 0.0 to 1.0
        """
        self._threat_level = level
        self._risk_score = probability
        
        # Update status card
        color_map = {
            "SAFE": C["green"],
            "WARNING": C["yellow"],
            "CRITICAL": C["red"],
        }
        color = color_map.get(level, C["green"])
        
        self._status_dot.configure(text_color=color)
        self._status_title.configure(text=f"SYSTEM {level}", text_color=color)
        
        desc_map = {
            "SAFE": "No threats detected. Real-time protection active.",
            "WARNING": "Suspicious activity detected. Review threat log.",
            "CRITICAL": "⚠ RANSOMWARE DETECTED! Immediate action required.",
        }
        self._status_desc.configure(text=desc_map.get(level, "Unknown status"))
        
        # Update risk meter via shared gauge helper
        self._set_risk_gauge(
            percent=probability * 100.0,
            classification=level,
            engine_label="ML Probability",
            color=color,
        )
    
    def update_guard_status(self, active: bool) -> None:
        """
        Update guard status indicator.
        
        Args:
            active: True if guard is running, False otherwise
        """
        if getattr(self, "_guard_active", None) == active:
            return
        self._guard_active = active
        if active:
            self._guard_status_label.configure(
                text="⬤ Guard: Active",
                text_color=C["green"]
            )
        else:
            self._guard_status_label.configure(
                text="⬤ Guard: Inactive",
                text_color=C["muted"]
            )


    def _generate_incident_report(self) -> None:
        import tkinter.messagebox
        include_ai = False
        if getattr(self._main_window, "ai_copilot", None):
            include_ai = tkinter.messagebox.askyesno("SentinelAI", "Include an AI-generated summary in this report? (This may take a few seconds)")

        if include_ai:
            if hasattr(self, "_ai_desc"):
                self._ai_desc.configure(text="Generating AI report summary...", text_color="#00d4ff")
            self.update_idletasks()
            import threading
            def _async_report():
                try:
                    ai_summary = self._main_window.ai_copilot.explain_scan(self._last_scan_result)
                    self.after(0, lambda: self._do_generate_report(ai_summary))
                except Exception as e:
                    self.after(0, lambda: self._do_generate_report(f"AI failed: {e}"))
            threading.Thread(target=_async_report, daemon=True).start()
        else:
            self._do_generate_report(None)

    def _do_generate_report(self, ai_summary: str = None) -> None:
        try:
            if ai_summary is not None and hasattr(self, "_ai_desc"):
                self._ai_desc.configure(text="AI summary complete.", text_color="#ffffff")
            import datetime
            ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            default_name = f"SentinelML_Incident_Report_{ts}.txt"
            
            import tkinter.filedialog
            import os
            from utils.paths import user_data_dir

            reports_dir = user_data_dir() / "reports"
            reports_dir.mkdir(parents=True, exist_ok=True)
            
            report_path = tkinter.filedialog.asksaveasfilename(
                title="Save SentinelML Incident Report",
                initialdir=str(reports_dir),
                initialfile=default_name,
                defaultextension=".txt",
                filetypes=[("Text files", "*.txt"), ("All files", "*.*")]
            )
            
            if not report_path:
                return
                
            import socket, platform
            hostname = socket.gethostname()
            os_info = platform.system() + " " + platform.release()
            
            report = f"SENTINELML V2 INCIDENT REPORT\n===============================\n"
            report += f"Timestamp: {datetime.datetime.now().isoformat()}\n"
            report += f"Hostname: {hostname}\nPlatform: {os_info}\n\n"

            if hasattr(self, "_last_scan_result") and self._last_scan_result is not None:
                sr = self._last_scan_result
                if getattr(sr, "simulated", False):
                    report += f"TELEMETRY SOURCE: SIMULATED EXTERNAL TELEMETRY ({getattr(sr, 'external_source', 'demo/fake_ransomware.py')})\n"
                    report += f"Scenario: {getattr(sr, 'scenario_title', 'Simulated')}\n\n"
                report += f"SCAN STATISTICS\n---------------\n"
                report += f"Scan State: {sr.state.value}\n"
                report += f"Files Inspected: {getattr(sr, 'files_inspected', 'N/A')}\n"
                report += f"Dirs Inspected: {getattr(sr, 'directories_inspected', 'N/A')}\n"
                report += f"Processes Analyzed: {getattr(sr, 'processes_analyzed', 'N/A')}\n"
                report += f"Duration: {getattr(sr, 'elapsed_seconds', 0.0):.2f} seconds\n\n"
                report += f"ANALYSIS RESULTS\n----------------\n"
                beh = getattr(sr, "behavioral_assessment", None) or {}
                report += f"Detection Engine: {getattr(sr, 'detection_engine', 'None')}\n"
                if beh:
                    b_pct = beh.get("behavioral_risk_percent")
                    b_cls = beh.get("risk_classification", "INCONCLUSIVE")
                    report += f"Behavioural Risk Score: {f'{b_pct}% ({b_cls})' if b_pct is not None else 'N/A (Inconclusive)'}\n"
                    report += f"Live Behavioural Assessment: {beh.get('verdict', 'Inconclusive.')}\n"
                    report += f"Behavioural Summary: {beh.get('summary', '')}\n"
                    report += f"Caveat: {beh.get('caveat', 'Not a guarantee that the system is safe.')}\n"
                report += f"ML Reliability: {getattr(sr, 'ml_reliability', 'UNAVAILABLE')}\n"
                report += f"ML Threat Level: {getattr(sr, 'threat_level', 'ANALYSIS_ERROR')}\n"
                report += f"ML Executed: {getattr(sr, 'ml_executed', False)}\n"
                if getattr(sr, 'ml_executed', False):
                    label = "Diagnostic Raw ML Score (Unreliable/OOD)" if getattr(sr, "ood_detected", False) else "ML Probability (malicious)"
                    report += f"{label}: {getattr(sr, 'ml_probability', 0.0):.4f}\n"
                if getattr(sr, 'error_message', None):
                    report += f"Errors: {sr.error_message}\n"
                if getattr(sr, 'suspicious_files', None):
                    report += f"Suspicious Files Found: {len(sr.suspicious_files)}\n"
                    for sf in sr.suspicious_files[:10]:
                        report += f"  - {sf}\n"
                features = getattr(sr, '_features', None)
                if features is not None and hasattr(features, 'shape') and features.shape == (1, 19):
                    f_list = features[0].tolist()
                    FEATURE_NAMES = [
                        "total_processes", "suspicious_process_count", "avg_entropy",
                        "max_entropy", "high_entropy_region_count", "malfind_injection_count",
                        "crypto_dll_count", "cmd_vssadmin_count", "network_connection_count",
                        "unique_external_ips", "file_handle_count", "registry_handle_count",
                        "orphan_process_count", "powershell_process_count",
                        "unsigned_module_count", "suspicious_mutex_count",
                        "abnormal_privilege_count", "suspicious_thread_count",
                        "defender_tampering_count"
                    ]
                    report += "\nML FEATURES (19)\n----------------\n"
                    for name, val in zip(FEATURE_NAMES, f_list):
                        report += f"  {name}: {val:.4f}\n"
            else:
                report += "No completed scan result available.\n"


            if ai_summary:
                report += f"\nSENTINELAI ANALYSIS\n-------------------\n{ai_summary}\n"
                
            with open(report_path, "w", encoding="utf-8") as f:
                f.write(report)
                
            import tkinter.messagebox
            if tkinter.messagebox.askyesno("Report Saved", f"Report saved successfully to:\n{report_path}\n\nWould you like to open it now?"):
                import webbrowser
                webbrowser.open(report_path)
                
        except Exception as e:
            logging.getLogger(__name__).error("Failed to generate report: %s", e)
