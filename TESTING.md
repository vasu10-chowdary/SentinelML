# SentinelML V2 — Testing & Verification Guide

This document covers all automated test suites and validation procedures for SentinelML V2 in both source and frozen (packaged) modes.

---

## 1. Unit Test Suite

Run the unit test suite covering single-instance mutex management, path resolution, demo data, threading, and safe ShellExecute:

```cmd
python -m unittest discover tests
```

Expected output:
- 18 tests passing (`OK`)

---

## 2. Headless Self-Test (`--selftest`)

Verifies model/scaler loading, 19-feature shape, valid `predict_proba` range, CustomTkinter theme assets, `%LOCALAPPDATA%` writability, and single-instance mutex bypass:

### From Source:
```cmd
python app.py --selftest
```

### From Frozen Executable:
```cmd
dist\SentinelML\SentinelML.exe --selftest
```

- Returns exit code `0` on success.
- Writes diagnostic report to `%LOCALAPPDATA%\SentinelML\selftest.txt`.

---

## 3. Scan Engine Verification & Fail-Safe Barrier Tests

Verifies scan cancellation speed in Phase 1 and Phase 2, and enforces that missing or corrupt models result in `ANALYSIS_ERROR` (never `SAFE`):

```cmd
python tools/verify_part_a.py
```

Expected output:
- Phase 1 cancel: `< 0.1s`, threat level `CANCELLED`
- Phase 2 cancel: `< 0.1s`, threat level `CANCELLED`
- Missing model test: threat level `ANALYSIS_ERROR`, scan state `scan_incomplete`, never `SAFE`

---

## 4. Frozen Distribution Smoke Tests

Runs the packaged `SentinelML.exe` with an isolated temporary `%LOCALAPPDATA%` directory:

```cmd
python tools/smoke_test_frozen.py
```

Verifies:
1. `--selftest` runs headlessly, creates `selftest.txt` with all 6 passes, and returns code 0.
2. `--demo` runs for 10 seconds, generates telemetry and `app.log`, leaves no `CRASH.log`, and shuts down cleanly.

---

## 5. Security & Secret Leak Scanner

Scans all files in `dist\SentinelML` and `dist\SentinelML_portable.zip` for API key patterns, forbidden files (`.env`, `alerts.json`, `*.log`), or hardcoded sensitive strings:

```cmd
python tools/secret_and_leak_scan.py
```

Expected output:
- `[CLEAN] Zero secrets, zero .env files, zero logs, zero alerts.json found in distribution.`

---

## 6. Extra Packaging Verifications

Verifies deployment edge cases on the frozen package:

```cmd
python tools/verify_frozen_extra.py
```

Checks:
1. Executable runs from paths with spaces (`Sentinel ML Test Spaces`).
2. Missing model in frozen directory correctly fails selftest with error code 1.
3. Single-instance mutex correctly reports `ERROR_ALREADY_EXISTS` (183) when another instance runs.

---

## 7. Stall Watchdog & Diagnostic Logging

SentinelML includes a background stall watchdog powered by Python's `faulthandler`. The watchdog is completely dormant by default with zero overhead during normal and frozen runs.

To enable the watchdog and verbose diagnostic heartbeat logging:

```cmd
set SENTINELML_WATCHDOG=1
```
or:
```cmd
set SENTINELML_DEBUG=1
```

When either variable is set to `1`:
- If any scan phase or background thread stalls for more than 15 seconds without kicking the watchdog, a Python thread stack trace is automatically dumped to `%LOCALAPPDATA%\SentinelML\logs\faulthandler_dump.txt`.
- GUI heartbeat interval telemetry (period, mean, p95, max gap) is recorded to `%LOCALAPPDATA%\SentinelML\logs\heartbeat.log`.
