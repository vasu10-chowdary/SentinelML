# SentinelML V2 — Architecture Overview

## System Architecture (Phase 1)

```
┌─────────────────────────────────────────────────────────────────────┐
│                          User launches app                          │
│                         python app.py                               │
└─────────────────────────────────────────────────────────────────────┘
                                  │
                                  ▼
┌─────────────────────────────────────────────────────────────────────┐
│                            app.py                                   │
│  ┌───────────────────────────────────────────────────────────────┐  │
│  │ 1. multiprocessing.freeze_support()                           │  │
│  │ 2. Setup logging → logs/app.log + console                     │  │
│  │ 3. Install crash handler → sys.excepthook                     │  │
│  │ 4. Import MainWindow (after logging configured)               │  │
│  │ 5. MainWindow.mainloop() — blocks until user closes           │  │
│  └───────────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────────┘
                                  │
                                  ▼
┌─────────────────────────────────────────────────────────────────────┐
│                    gui/main_window.py                               │
│  ┌───────────────────────────────────────────────────────────────┐  │
│  │ MainWindow(ctk.CTk)                                           │  │
│  │                                                               │  │
│  │  ┌──────────────┐  ┌─────────────────────────────┐           │  │
│  │  │   Sidebar    │  │    Content Area             │           │  │
│  │  │ ┌──────────┐ │  │  (pages switch visibility)  │           │  │
│  │  │ │ ⚡ Brand │ │  │                             │           │  │
│  │  │ ├──────────┤ │  │  ┌───────────────────────┐  │           │  │
│  │  │ │🏠 Dash   │ │  │  │  DashboardPage        │  │           │  │
│  │  │ │🛡️ Threats│ │  │  │  (visible by default) │  │           │  │
│  │  │ │⚙️ Settings│ │  │  └───────────────────────┘  │           │  │
│  │  │ └──────────┘ │  │                             │           │  │
│  │  │   (230px)    │  │  ┌───────────────────────┐  │           │  │
│  │  └──────────────┘  │  │  ThreatsPage          │  │           │  │
│  │                    │  │  (hidden)             │  │           │  │
│  │                    │  └───────────────────────┘  │           │  │
│  │                    │                             │           │  │
│  │                    │  ┌───────────────────────┐  │           │  │
│  │                    │  │  SettingsPage         │  │           │  │
│  │                    │  │  (hidden)             │  │           │  │
│  │                    │  └───────────────────────┘  │           │  │
│  │                    └─────────────────────────────┘           │  │
│  └───────────────────────────────────────────────────────────────┘  │
│                                                                     │
│  On close: WM_DELETE_WINDOW → save config → destroy()              │
└─────────────────────────────────────────────────────────────────────┘
                                  │
                                  ▼
┌─────────────────────────────────────────────────────────────────────┐
│                        config.py                                    │
│  ┌───────────────────────────────────────────────────────────────┐  │
│  │ load() → reads .sentinelml_v2.json or returns DEFAULTS       │  │
│  │ save() → writes .sentinelml_v2.json atomically (.tmp rename) │  │
│  └───────────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────────┘
```

---

## Component Responsibilities

### app.py (Entry Point)
- **Purpose:** Bootstrap application, configure logging, handle crashes
- **Key Functions:**
  - `_setup_logging()` — configure file + console handlers
  - `_install_crash_hook()` — catch unhandled exceptions → CRASH.log + dialog
  - `main()` — freeze_support, import MainWindow, start mainloop

**Why minimal?** All GUI logic lives in `gui/` so the entry point stays stable during PyInstaller builds.

---

### config.py (Configuration Manager)
- **Purpose:** Persist user preferences to `.sentinelml_v2.json`
- **Key Functions:**
  - `load()` — read config or fallback to DEFAULTS
  - `save()` — atomic write via .tmp rename
  - `is_first_run()` — check if config file exists

**Defaults:**
```python
{
  "setup_done": False,
  "permissions": {
    "process_scan": True,
    "file_watch": True,
    "registry_watch": True,
    "autostart": False
  },
  "theme": "dark",
  "appearance_mode": "dark",
  "color_theme": "blue"
}
```

---

### constants.py (UI Constants)
- **Purpose:** Single source of truth for colors, fonts, sizes
- **Key Exports:**
  - `COLOURS` — dark theme palette (bg, panel, accent, etc.)
  - `FONT_PREFERENCE` — fallback font stack (Segoe UI → Inter → Helvetica → Arial)
  - `WINDOW_TITLE`, `WINDOW_MIN_W`, `WINDOW_MIN_H` — window defaults

**Why centralized?** Changing one color constant updates the entire UI.

---

### gui/main_window.py (Main Window)
- **Purpose:** Top-level CTk window with sidebar navigation
- **Key Responsibilities:**
  - Load config via `config.load()`
  - Build sidebar (brand, nav buttons, version info)
  - Instantiate page frames (Dashboard, Threats, Settings)
  - Handle page switching (`_show_page()`)
  - Run periodic tick (1s heartbeat for uptime counter)
  - Save config on close (`_on_close()`)

**Layout:**
- Grid with 2 columns: sidebar (fixed 230px) + content (weight=1)
- Pages placed in `grid(row=0, column=1)` and shown/hidden via `grid()` / `grid_remove()`

---

### gui/pages/dashboard.py (Dashboard Page)
- **Purpose:** Home screen with status card and stat tiles
- **Components:**
  - Status card: "SYSTEM SAFE" indicator + "Run Scan" button
  - Stat tiles: Scans Today, Threats Found, Blocked, Guard Uptime
  - Recent activity feed (placeholder in Phase 1)

**Public API:**
```python
update_stats(scans=0, threats=0, blocked=0, uptime_s=0)
```
Called by MainWindow's `_tick()` to refresh uptime counter.

---

### gui/pages/threats.py (Threat Log Page)
- **Purpose:** Scrollable table of detected threats
- **Components:**
  - Column header bar (Time, Severity, Category, Description, Status)
  - Scrollable list area
  - "Clear Log" button

**Public API:**
```python
load_alerts(alerts: list[dict])
```
Populates table with alert dicts from `logs/alerts.json` (Phase 2).

---

### gui/pages/settings.py (Settings Page)
- **Purpose:** User preferences and system permissions
- **Components:**
  - Protection toggles (Process Scanner, File Watch, Registry Monitor)
  - Startup toggle (Windows registry integration)
  - About section (version, description)

**Key Logic:**
- Toggles call `_toggle(key, value)` → updates config → saves immediately
- Autostart adds/removes registry key at:  
  `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`

---

## Data Flow (Phase 1)

```
User Action            Component               Result
───────────────────────────────────────────────────────────────────────
Launch app         →   app.py                → Logs initialized
                   →   MainWindow.__init__   → Config loaded, pages built
                   →   mainloop()            → Window stays open

Click nav button   →   _show_page()          → Hide old page, show new page
                   →   grid_remove() / grid() → CSS-style visibility toggle

Toggle setting     →   _toggle()             → Update config dict
                   →   config.save()         → Write .sentinelml_v2.json

Close window       →   _on_close()           → Save config
                   →   destroy()             → Tkinter cleanup
                   →   mainloop() returns    → Process exits
```

---

## File System Layout

```
SentinalMl/
├── app.py                      # Entry point (89 lines)
├── config.py                   # Config manager (65 lines)
├── constants.py                # UI constants (43 lines)
├── gui/
│   ├── __init__.py             # Empty
│   ├── main_window.py          # Main window (230 lines)
│   └── pages/
│       ├── __init__.py         # Empty
│       ├── dashboard.py        # Dashboard page (125 lines)
│       ├── threats.py          # Threat log page (150 lines)
│       └── settings.py         # Settings page (140 lines)
├── logs/
│   └── app.log                 # Runtime logs (auto-created)
├── model/                      # ML model files (Phase 2)
├── .sentinelml_v2.json         # User config (created on first close)
├── CRASH.log                   # Created only on unhandled exception
├── README.md                   # Project overview
├── PHASE_1_COMPLETE.md         # Verification report
├── TEST_PHASE_1.md             # Testing guide
└── PHASE_1_SUMMARY.txt         # Quick summary
```

---

## Why This Architecture?

### 1. No Splash Screen
**Problem in V1:** Splash was `overrideredirect(True)` + `-topmost`, hiding main window  
**Solution in V2:** Main window visible immediately, no hidden tricks

### 2. Single Process (Phase 1)
**Problem in V1:** `--guard` subprocesses accumulated without checks  
**Solution in V2:** Pure GUI-only in Phase 1, guard added later with singleton lock

### 3. Predictable Startup
**Problem in V1:** Complex setup wizard, multiple window transitions  
**Solution in V2:** Same launch sequence every time, config persists

### 4. Proper Logging
**Problem in V1:** Logs written to `_internal/` (hidden from user)  
**Solution in V2:** Logs to `logs/app.log` in project root

### 5. Standard Windows
**Problem in V1:** `overrideredirect(True)` windows lost focus and taskbar entries  
**Solution in V2:** Normal CTk windows with title bars and taskbar buttons

---

## Extension Points (Phase 2+)

### Adding ML Model
```python
# In gui/pages/dashboard.py
def _on_scan(self):
    from model.scanner import scan_system
    results = scan_system()
    self._update_threat_log(results)
```

### Adding Background Guard
```python
# In app.py main()
if config.get("permissions", {}).get("process_scan"):
    from guard.process_monitor import start_guard
    start_guard()  # with singleton check
```

### Adding Real-Time Alerts
```python
# In gui/main_window.py
def _watch_alerts(self):
    from watchdog.observers import Observer
    observer = Observer()
    observer.schedule(handler, "logs/alerts.json")
    observer.start()
```

---

## Key Design Principles

1. **Separation of Concerns**
   - Entry point (app.py) handles bootstrap only
   - GUI logic lives in gui/
   - Config management isolated in config.py

2. **Fail-Fast with Visibility**
   - Crash handler writes CRASH.log AND shows native dialog
   - Comprehensive logging at all levels
   - Debug logs show page switches, config saves

3. **Graceful Degradation**
   - Font fallback (Segoe UI → Inter → Arial → TkDefaultFont)
   - Config load failure → fallback to DEFAULTS
   - Missing dependencies logged but app continues

4. **Future-Proof Structure**
   - `model/` folder ready for Phase 2
   - Page classes have public APIs for external updates
   - Config system supports adding new keys

---

## Testing Strategy

### Unit-Level
- Each page can be instantiated independently
- Config manager tested with missing/corrupt files

### Integration-Level
- Full app launch → verify all pages load
- Navigation → verify page switching
- Close → verify config persists

### System-Level
- Launch → stay open → close → relaunch cycle
- Process cleanup (no orphaned python.exe)
- Registry integration (autostart toggle)

---

## Phase Roadmap

**Phase 1 (Current):** ✅ Stable GUI foundation  
**Phase 2A:** ML model loading and scanning  
**Phase 2B:** Threat detection and logging  
**Phase 2C:** Real-time monitoring (file/process/registry)  
**Phase 3:** PyInstaller EXE build  
**Phase 4:** Background guard with singleton lock  

Each phase builds on the stable foundation established in Phase 1.

---

## Performance Characteristics (Phase 1)

- **Startup Time:** ~1s (cold launch with CustomTkinter import)
- **Memory Usage:** ~70MB (Python + Tk + CustomTkinter)
- **CPU Usage:** <1% idle, spikes during page transitions
- **File I/O:** Config save on close only (no continuous writes)

---

## Security Considerations (Phase 1)

- **Config File:** Stored in plain text JSON (no secrets)
- **Registry Access:** HKCU only (no admin required)
- **Logs:** May contain stack traces (keep logs/ in .gitignore)
- **Crash Logs:** Show full traceback (no secrets in error messages)

Phase 2 will add:
- Model file integrity checks (hash verification)
- Sanitized logging (redact sensitive paths)
- Secure inter-process communication for guard

---

**Architecture Status:** Phase 1 Complete ✅  
**Last Updated:** August 24, 2026
