# v3.1.0 — release evidence (Kali verification, historical + Windows re-verification)

**Date:** 2026-10-30 (Kali verification — historical, preserved unchanged)
**Windows re-verification:** 2026-11-07 / 2026-11-08 on commit `8642e6a`
(`release/v3.1.0`: catalog-signed verification, FP remediation, audit fixes)
**Scope:** Read-only verification of the Kali-compatible implementation, the process-only
scan fix, the `INCONCLUSIVE` contract and the frozen Windows artifacts. No real ransomware
or malicious samples were used; the only scan fixture was a self-created directory
containing `notes.txt`, `data.bin` and `hello.sh`.
**Environment:** Kali GNU/Linux Rolling 2026.1 (kernel 6.18.12+kali-amd64, Python 3.13.12,
Tk 8.6) in a headless VirtualBox VM with Xvfb 1600×1000; Windows 11 host for the
cross-platform suite.

This directory is a sanitized subset of the audit evidence. Absolute user paths were
genericized; the original evidence remains outside the repository.

> **Reading order — two distinct test suites, two distinct dates.**
> The *release suite* is a 17-file subset (369 tests as of commit `8642e6a`). The *full
> suite* is the whole `tests/` tree (915 collected by pytest; 618 by unittest, which does
> not collect the pytest-style LBS-1 modules). They are reported separately below and
> must not be conflated.
> Everything dated **2026-10-30** — the Kali results, `FINAL_DEMO_REPORT.md`,
> `SOC_DATA_QUALITY.md`, `environment.txt` and the original `logs/*` files — is
> **historical evidence** and is preserved byte-for-byte. Those files record
> `scanner/live_scanner.py` as `fe34386f…`, which was correct before the catalog-signed
> verification work. The current pin is `162a7497…`; only `frozen_artifacts.sha256` was
> updated, and the historical reports were deliberately not rewritten.
> **Kali was not re-run for commit `8642e6a`.** No current Kali number is claimed.

---

## Key results

| Check | Result |
|---|---|
| Application launch (Kali) | Startup animation, dashboard, Guard and SOC start; 0 ERROR / 0 Traceback |
| Host monitoring / Guard / SOC feed | Live, real telemetry; simulation entries explicitly labelled `[SIMULATION]` |
| Live Host Scan page | Loads and runs a process-only scan |
| Filesystem CUSTOM scan | 3 files, 0 errors, `SAFE`, p = 0.32 (34.3 s sklearn warm-up of 36.9 s total) |
| Process-only scan | 65 processes, 0 errors, `SAFE`, p = 0.29, 1.24 s — path requirement fixed |
| GUI QUICK scan (Kali) | 4/19 sensors unavailable → `INCONCLUSIVE — LIMITED COVERAGE` |
| Error handling (5 mocked scenarios) | All non-`SAFE`; no fabricated probability |
| Release suite, Kali (historical, 2026-10-30) | 355 passed, 4 skipped, 0 failed in 306.34 s — **not re-verified for `8642e6a`**; the suite has since grown by 10 tests |
| Release suite, Windows (2026-11-07, commit `8642e6a`) | **366 passed, 3 skipped, 0 failed** in 161.35 s (369 tests, 17 files) |
| Full suite, Windows (2026-11-07, tree of `8642e6a`) | **900 passed, 15 skipped, 0 failed**, 25 subtests, 915 collected in 519.24 s; unittest: **618 ran, OK (skipped=1)** in 406.59 s |
| FP evidence gate, Windows (2026-11-08) | **119 passed, 25 subtests passed**, 0 failed in 9.04 s |
| Exhibition suite, Windows (2026-11-07; 51 tests, outside the release suite) | **51 passed, 0 failed** in 71.54 s |
| Frozen Windows isolation, Windows (2026-11-07; 16 tests) | **16 passed, 0 failed** in 21.21 s |
| Frozen Windows artifacts | 9/9 SHA-256 hashes match the current tree (`sha256sum -c` exit 0); the `scanner/live_scanner.py` entry was re-pinned to `162a7497…` for the authorized catalog-signature implementation, the other 8 are unchanged |

### Windows re-verification detail (commit `8642e6a`)

The release suite grew from 359 to **369 tests** because the same commit added 6
`TestLegacyRecordBackwardCompatibility` tests to `tests/test_scan_audit.py` and 4
`TestEvidenceBasedVerdictContract` tests to `tests/test_inconclusive_handling.py`. Both
files are part of the 17-file release suite, so the older 357/2/0 figure no longer
describes it.

The 3 release-suite skips on Windows are:

- `tests/test_lbs1_inotify.py:134` — `inotify requires Linux`
- `tests/test_lbs1_inotify.py:148` — `inotify requires Linux`
- `tests/test_scan_audit.py:270` — `Tk unavailable: Can't find a usable init.tcl`
  (environmental Python 3.14 / Tk 8.6.15 flake, not a platform contract)

The 15 full-suite skips are 12 environmental Tk guards in
`tests/test_command_center.py::TestCommandCenter3DCanvas` (all 12 pass in a fresh
process: `12 passed in 0.70s`), 1 symlink-privilege guard
(`tests/test_integrity_upgrade.py:91`) and the same 2 inotify tests. The legitimate
non-Tk skip baseline is therefore 3.

**Scope limitation:** the 17-file release suite contains neither
`tests/test_false_positive_evidence_gate.py` (119 tests) nor
`tests/test_exhibition_suite.py` (51 tests). The catalog-signed verification and
false-positive remediation are covered by the **full suite** and the **FP evidence
gate** rows above, not by the release-suite row.

Timing provenance: the full pytest run (16:37 IST) and unittest run (16:44 IST) executed
on the working tree that was recorded as commit `8642e6a` at 16:58 IST; the tracked tree
was verified clean against `HEAD` afterwards. The release-suite re-run (17:16 IST)
executed after the commit.

---

## Contents

### Reports

- [FINAL_DEMO_REPORT.md](FINAL_DEMO_REPORT.md) — full audit: launch, features, scans,
  error handling, SOC data quality, tests, limitations, verdict. **Historical
  (2026-10-30), preserved unchanged**; its recorded `scanner/live_scanner.py fe34386f…`
  and 357/2/0 figures describe the pre-catalog tree, not commit `8642e6a`.
- [SOC_DATA_QUALITY.md](SOC_DATA_QUALITY.md) — what is real telemetry and what is simulated;
  the `THREATS (24H)` conflation and clock-skew findings. **Historical (2026-10-30).**
- [environment.txt](environment.txt) — host and guest versions, launch command, test
  invocation, frozen-artifact statement. **Historical (2026-10-30)** with a dated
  2026-11-07 annotation recording the `live_scanner.py` re-pin; the original text is intact.
- [frozen_artifacts.sha256](frozen_artifacts.sha256) — recorded SHA-256 values for the nine
  frozen artifacts; verify from the repository root:
  `sha256sum -c docs/releases/v3.1.0/frozen_artifacts.sha256` (**9/9 OK**).
  Updated 2026-11-07: the `scanner/live_scanner.py` entry moved from `fe34386f…` to
  `162a7497…` to match the authorized catalog-signed verification implementation, the
  same re-pin already applied to `FROZEN_WINDOWS_HASHES` in `tests/lbs1_support.py`
  (audit finding A-01). The other eight entries are byte-identical to the 2026-10-30
  record. The frozen-artifact set is unchanged: the nine paths listed in
  `environment.txt` under `WINDOWS FROZEN ARTIFACTS`.

### Screenshots (Kali, headless Xvfb)

All badge-bearing pages were re-captured on 2026-10-30 from the running v3.1.0 source tree;
the sidebar version badge reads `v3.1.0`. The startup frame is unchanged because the splash
screen does not render a version badge.

| File | Shows |
|---|---|
| [screenshots/startup_animation_1.png](screenshots/startup_animation_1.png) | Cinematic startup frame |
| [screenshots/dashboard.png](screenshots/dashboard.png) | Dashboard: Host Monitored, Guard Active, SOC feed with `[SIMULATION]` label |
| [screenshots/live_host_scan_page.png](screenshots/live_host_scan_page.png) | Live Host Scan page, idle 3D core |
| [screenshots/gui_scan_inconclusive.png](screenshots/gui_scan_inconclusive.png) | GUI QUICK scan result: `INCONCLUSIVE — LIMITED COVERAGE`, 4/19 sensors missing |
| [screenshots/dashboard_after_gui_scan.png](screenshots/dashboard_after_gui_scan.png) | Dashboard after the GUI scan |
| [screenshots/scan_audit_history.png](screenshots/scan_audit_history.png) | Persisted scan audit history |

### Logs — historical (2026-10-30, preserved byte-for-byte)

- `logs/final_scans_output.txt` — filesystem CUSTOM and process-only scan JSON.
- `logs/error_handling_results.txt` — five mocked failure scenarios.
- `logs/full_test_log.txt` — per-file Kali run (308 passed, 7 skipped in 99.21 s) for the
  LBS-1, scan-audit and process-only files.
- `logs/gui_audit_tests.log` — `test_scan_audit.py` re-run with a display: 12 passed.
- `logs/kali_release_suite.log` — 17-file release suite on Kali: 355 passed, 4 skipped.
  **Historical only; Kali was not re-run for commit `8642e6a`.**
- `logs/windows_release_suite_clean.log` — 17-file release suite on Windows: 357 passed,
  2 skipped. **Superseded by the 2026-11-07 re-run below** (the suite gained 10 tests).
- `logs/windows_release_suite_alternate_run.log` — alternate Windows run with the Tk
  teardown flake (`invalid command name "tcl_findLibrary"`); the failing test passes in
  isolation.
- `logs/app_startup.log` — startup sequence with 0 errors.

### Logs — Windows re-verification (commit `8642e6a`)

- `logs/windows_release_suite_20261107.log` — 17-file release suite, 369 tests:
  **366 passed, 3 skipped, 0 failed** in 161.35 s, with `-rs` skip reasons.
- `logs/windows_full_suite_20261107.log` — full `tests/` tree under pytest:
  **900 passed, 15 skipped, 0 failed**, 25 subtests, 915 collected in 519.24 s.
- `logs/windows_unittest_20261107.log` — `unittest discover -s tests -p "test_*.py"`:
  **Ran 618 tests, OK (skipped=1)** in 406.592 s. Raw output, including the Tk
  `bgerror` teardown noise emitted by the GUI tests.
- `logs/windows_fp_evidence_gate_20261108.log` — `tests/test_false_positive_evidence_gate.py`:
  **119 passed, 25 subtests passed** in 9.04 s.
- `logs/windows_exhibition_suite_20261107.log` — `tests/test_exhibition_suite.py -v`
  (51 tests, not part of the release suite): **51 passed, 0 failed** in 71.54 s. Covers the
  hardened benign bulk-operations assertion.
- `logs/windows_exhibition_repeat_run2_20261107.log` — repeat run 2 (`-q`):
  **51 passed** in 38.03 s.
- `logs/windows_exhibition_repeat_run3_20261107.log` — repeat run 3 (`-q`):
  **51 passed** in 46.97 s. Three consecutive clean runs of the same 51 tests, including
  `TestSecurityTestLab::test_scenario_benign_bulk_ops`.
- `logs/windows_frozen_isolation_20261107.log` — `tests/test_lbs1_windows_isolation.py`
  (16 tests): **16 passed, 0 failed** in 21.21 s. Confirms the Linux collectors still
  refuse to run on Windows after the `live_scanner.py` changes.

**Sanitization of the re-verification logs (2026-11-09).** Three of these logs captured the
host username in absolute paths — `windows_full_suite_20261107.log` (1 occurrence),
`windows_unittest_20261107.log` (60 plain + 3 escaped) and
`windows_exhibition_suite_20261107.log` (1, the pytest `rootdir` line). Only the
`C:\Users\<name>` prefix was genericized to `C:\Users\<user>`, matching the convention
already used by the 2026-10-30 evidence. The substitution was applied at byte level so the
non-UTF8 Tk `bgerror` noise in the unittest log is preserved. Scope was verified three ways:
reversing the substitution reproduces the original bytes exactly, every result-bearing line
is identical before and after (5 / 72 / 2 lines respectively), and the byte-length delta
equals the substitution delta exactly (+1 / +63 / +1). All quoted counts, timestamps,
warning texts and test names are unchanged. The other five re-verification logs contained
no host paths and were not touched. No credential, API key or secret was found in any of
the eight logs; the `token=` values in the unittest log are per-scan UUID correlation IDs,
not authentication tokens.

### Scripts

- `scripts/final_scans.py` — runs the two scans documented above.
- `scripts/error_handling.py` — mock-based failure scenarios; model files are not modified.

Both scripts had their absolute paths genericized (repo root resolved from `__file__`,
fixture created under the current user's home) before publication; the logic is unchanged.

---

## Reproduction

```bash
# Release suite — 17 files, 369 tests as of commit 8642e6a (was 359 on 2026-10-30)
# Windows result: 366 passed, 3 skipped, 0 failed
python -m pytest -p no:cacheprovider -q -rs \
  tests/test_lbs1_*.py tests/test_scan_audit.py tests/test_scan_engine_process_only.py \
  tests/test_inconclusive_handling.py tests/test_unified_dashboard.py

# Full suite — 915 collected by pytest; Windows result: 900 passed, 15 skipped, 0 failed
python -m pytest tests -q -p no:cacheprovider

# Full suite under unittest — 618 tests (pytest-style LBS-1 modules are not collected)
# Windows result: Ran 618 tests, OK (skipped=1)
python -m unittest discover -s tests -p "test_*.py"

# False-positive evidence gate — 119 tests, 25 subtests (not part of the release suite)
python -m pytest tests/test_false_positive_evidence_gate.py -q -p no:cacheprovider

# Exhibition suite — 51 tests (not part of the release suite); Windows: 51 passed
python -m pytest tests/test_exhibition_suite.py -v -p no:cacheprovider

# Frozen Windows isolation — 16 tests; Windows: 16 passed
python -m pytest tests/test_lbs1_windows_isolation.py -q -p no:cacheprovider

# Frozen artifacts — must report 9/9 OK from the repository root
sha256sum -c docs/releases/v3.1.0/frozen_artifacts.sha256

# Headless GUI launch (Kali reproduction, historical)
Xvfb :99 -screen 0 1600x1000x24 &
DISPLAY=:99 python3 app.py
```

The Tk-dependent skips are environmental: Python 3.14 with Tk 8.6.15 intermittently
fails to read `init.tcl` when many Tk roots are created in one process. Re-running an
affected module in a fresh interpreter executes those tests normally. No skip decorator
was added or altered to produce the numbers above.

## Caveats

- The GUI was exercised on a headless Xvfb display, not a physical Kali desktop.
- No detection accuracy is claimed. The model is `EXPERIMENTAL_SYNTHETIC_BASELINE_V1`;
  `SAFE` results on a clean host are model outputs, not proof of real-world detection.
- `QUICK`/`FULL` scans on Linux are `INCONCLUSIVE` by design while Windows-only sensors are
  missing.
- The SOC widgets have the two display caveats documented in
  [SOC_DATA_QUALITY.md](SOC_DATA_QUALITY.md); they do not affect scan verdicts.
- The alert store uses naive timestamps and can show clock-skew artifacts when shared
  between hosts in different time zones.
- **Certificate revocation is not checked** by the crypt32 fallback used for catalog-signed
  verification. The dashboard discloses this in the `Signature verifier` line for the
  `chain_fallback` state, but exported incident reports do not render
  `signature_verifier_state`, so the caveat is absent from an exported report read on its
  own.
- **Kali was not re-verified for commit `8642e6a`.** The catalog-signed verification path is
  Windows-only and was exercised on Windows only; the 2026-10-30 Kali evidence does not
  cover it.

## Checksums

See [SHA256SUMS.txt](SHA256SUMS.txt) — **29 entries** (21 original + 8 Windows
re-verification logs). Verify with `sha256sum -c SHA256SUMS.txt` from this directory;
all 29 report `OK`. The three entries that changed are `README.md`, `environment.txt` and
`frozen_artifacts.sha256`; the other 18 original entries — including
`FINAL_DEMO_REPORT.md`, `SOC_DATA_QUALITY.md`, all 8 historical logs, the 6 screenshots and
the 2 scripts — are byte-identical to the 2026-10-30 manifest.
