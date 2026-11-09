# SentinelML Release Notes

---

## v3.1.0 — Kali Linux Compatibility and Catalog-Signed Verification

**Initial release date:** 2026-10-30
**Updated:** 2026-11-07 (Windows re-verification 2026-11-07 / 2026-11-08)
**Base:** `a37046d` (existing `v3.0.0` tag) → `14753bb` → **`8642e6a`** on branch
`release/v3.1.0`
**Type:** Source release (no new binary assets)
**Publication status:** commit `8642e6a` is local; nothing has been pushed, tagged or
published for this update.

### Highlights

v3.1.0 makes the existing Linux implementation demonstrably runnable and testable on
Kali Linux without changing the detection model, the 19-feature contract or any frozen
ML artifact. It also fixes the process-only scan path and completes the honest
`INCONCLUSIVE` contract across the UI.

The 2026-11-07 update adds Windows catalog-signed Authenticode verification, removes a
false-positive source in staging paths, persists per-process detection evidence, and
discloses the signature verifier state and its revocation limitation in the dashboard.
The model, scaler, metrics and predictor artifacts, the 19-feature ordering and the
0.50/0.90 thresholds are unchanged. `scanner/live_scanner.py` was extended and its
recorded hash re-pinned to match.

### What's new

1. **Kali Linux verification.**
   The application was launched and exercised on Kali GNU/Linux Rolling 2026.1
   (kernel 6.18.12+kali-amd64, Python 3.13.12, Tk 8.6) under a headless Xvfb 1600×1000
   display. Startup animation, dashboard, host monitoring, Guard, SOC feed, Live Host Scan
   page, filesystem scan, process-only scan and a GUI scan all completed with **0 ERROR /
   0 Traceback** in the application logs. Screenshots and raw logs are published in
   [docs/releases/v3.1.0/](docs/releases/v3.1.0/README.md).

2. **Process-only scan fix.**
   `scanner/scan_engine.py` no longer aborts a `ScanType.PROCESS` scan with
   `No valid scan paths`. The filesystem-path requirement now applies to path-based scan
   types only, and the model runs only after a valid feature vector exists.
   Verified: 65 processes, 0 process errors, `SAFE`, p = 0.29, 1.24 s total.
   Regression file `tests/test_scan_engine_process_only.py` (6 tests) covers the missing
   path, ignored supplied paths, CUSTOM still requiring paths, missing custom path,
   process failure → `ANALYSIS_ERROR`, and ML failure → `ANALYSIS_ERROR`.

3. **INCONCLUSIVE state completed across the UI.**
   When Linux cannot supply Windows-only sensors, the dashboard routes an
   `INCONCLUSIVE` result through the completion path, marks tiles as limited coverage,
   suppresses alert generation, describes the ML number as "model output only", and the 3D
   core renders an amber `INCONCLUSIVE // LIMITED TELEMETRY` state. `LIMITED_COVERAGE` is
   mapped consistently. Scenario-lab cancellation now accepts the same completed states.

4. **LBS-1 Linux behavioral pipeline (experimental).**
   New modules: `scanner/linux_processes.py`, `linux_telemetry.py`, `linux_entropy.py`,
   `linux_fs_types.py`, `linux_inotify.py`; `ml/linux_schema.py`, `linux_dataset.py`,
   `linux_train.py`, `linux_evaluate.py`, `linux_predictor.py`; verification tooling in
   `tools/lbs1/`. The pipeline is gated and documented; **no validated Linux detector is
   claimed**.

5. **Linux packaging and documentation.**
   `packaging/linux/SentinelML_Linux.spec` and `packaging/linux/build_appimage.sh`, plus
   installation, platform, build, schema and accuracy-audit documents.

6. **Sanitized evidence package.**
   Reports, screenshots, scan outputs, error-handling results and logs under
   `docs/releases/v3.1.0/`, with SHA-256 checksums.

The following five items were added by the 2026-11-07 update (commit `8642e6a`).

7. **Catalog-signed Authenticode verification.**
   `scanner/live_scanner.py` now classifies Windows catalog-signed binaries instead of
   reporting every vendor executable as "no embedded signature". The chain is
   `CryptCATAdminAcquireContext2("sha256")` → `CryptCATAdminCalcHashFromFileHandle2`
   (live OS digest, never a stored hash) → a single `CryptCATAdminEnumCatalogFromHash`
   lookup → detached PKCS#7 parsing via `CryptQueryObject`, signer selection and
   `CertGetCertificateChain` / `CertVerifyCertificateChainPolicy` (AUTHENTICODE).
   `catalog_signed` is returned from one site only, after **both** digest membership and a
   trusted chain are established. `_catalog_or_unsigned` upgrades a classification, it
   never downgrades one: a tampered file whose hash is no longer in the catalog falls back
   to `unsigned`, and a file with no catalog coverage stays `unsigned`. Results are bounded
   by `_SIGNATURE_CACHE_MAX = 512` and `_CATALOG_TRUST_CACHE_MAX = 64`.

8. **Staging-path false-positive remediation.**
   Authenticode vendor binaries living in staging paths were inflating false positives.
   The crypt32 fallback now measures the signature digest, catalog membership and the
   certificate chain directly with `CertGetCertificateChain` and
   `CertVerifyCertificateChainPolicy` when `WinVerifyTrust` reports
   `TRUST_E_PROVIDER_UNKNOWN (0x800B0001)`. Separately, a live-host `WARNING`
   (0.50 ≤ p < 0.90) without a corroborating indicator now returns `INCONCLUSIVE` — a
   withheld verdict — rather than an elevated one. `CRITICAL` (p ≥ 0.90) and sandbox
   simulations are untouched, and the `malfind_injection_count` corroboration gate is
   preserved.

9. **Per-process detection evidence.**
   `utils/scan_audit.py` persists the concrete rows behind each warning-gate feature
   (process name, PID and the measured value) under `detection_evidence`, capped at
   `_MAX_EVIDENCE_ROWS_PER_FEATURE = 8` rows per feature and `_EVIDENCE_TEXT_LIMIT = 320`
   characters per field. The dashboard renders these rows read-only: an absent or
   malformed evidence block produces no lines and never invents a finding.

10. **Verifier-state and certificate-revocation disclosure in the dashboard.**
    Scan history now shows a `Signature verifier` line alongside `Detection evidence`,
    using four explicit states — `available`, `chain_fallback`, `unavailable` and
    `unsupported` (`gui/pages/dashboard.py:1797`). The `chain_fallback` text states in
    plain language that "revocation status is not checked", so a crypt32-verified chain is
    not presented as a revocation-checked one. An `unavailable` host is labelled
    "suspicious statuses below mean 'unverifiable'", not clean.

11. **Audit and evidence integrity improvements.**
    Legacy audit records still load and append unchanged: `detection_evidence` and
    `signature_verifier_state` are additive keys in `_RECORD_KEYS`, covered by 6 new
    legacy-compatibility tests in `tests/test_scan_audit.py`. The withheld-verdict contract
    gained 4 tests in `tests/test_inconclusive_handling.py`, and
    `tests/test_false_positive_evidence_gate.py` adds 119 tests (not part of the 17-file
    release suite). The benign bulk-operations scenario in
    `exhibition/security_test_lab.py:1070` now accepts `INCONCLUSIVE` as a non-false-positive
    state while `WARNING`, `CRITICAL` and `THREAT_DETECTED` still fail. The frozen ML
    artifacts (`models/saved_model.pkl`, `models/scaler.pkl`, `models/metrics.json`,
    `ml/predictor.py`), the 19-feature ordering and the 0.50/0.90 thresholds are
    byte-identical; `scanner/live_scanner.py` was extended, so its recorded hash was
    re-pinned in `tests/lbs1_support.py` and in
    `docs/releases/v3.1.0/frozen_artifacts.sha256`.

### Fixes

| Fix | File |
|---|---|
| Process-only scans no longer require filesystem paths | `scanner/scan_engine.py` |
| POSIX root `/` treated as unsafe target but not as a path prefix (temp dirs stay usable) | `exhibition/integrity_watchtower.py` |
| Scenario-lab cancellation race accepts SAFE/INCONCLUSIVE/LIMITED_COVERAGE and clears inconclusive flags | `exhibition/scenario_lab.py` |
| INCONCLUSIVE results reach the completion UI; no alerts for inconclusive scans; detailed coverage text | `gui/pages/dashboard.py` |
| INCONCLUSIVE / LIMITED_COVERAGE mapped to the amber core state | `gui/dashboard_3d.py` |
| Unified dashboard regression coverage for the new states | `tests/test_unified_dashboard.py` |
| Application version reported as v3.1.0 | `constants.py`, `gui/pages/settings.py` |

Added by the 2026-11-07 update:

| Fix | File |
|---|---|
| Catalog-signed binaries no longer reported as "no embedded signature"; upgrade-only classification, tampered files drop to `unsigned` | `scanner/live_scanner.py` |
| Crypt32 fallback measures digest, catalog membership and chain when `WinVerifyTrust` has no provider | `scanner/live_scanner.py` |
| Uncorroborated live-host WARNING (0.50 ≤ p < 0.90) withholds the verdict as `INCONCLUSIVE`; CRITICAL and simulations untouched | `scanner/scan_engine.py` |
| Per-process detection evidence persisted, capped at 8 rows/feature and 320 chars/field | `utils/scan_audit.py` |
| Dashboard discloses detection evidence and the signature verifier state, including the unchecked-revocation caveat | `gui/pages/dashboard.py` |
| Benign bulk-operations assertion accepts `INCONCLUSIVE`; WARNING/CRITICAL/THREAT_DETECTED still fail | `exhibition/security_test_lab.py` |
| False-positive evidence gate: 119 tests | `tests/test_false_positive_evidence_gate.py` |
| Legacy audit compatibility (6 tests) and withheld-verdict contract (4 tests) | `tests/test_scan_audit.py`, `tests/test_inconclusive_handling.py` |
| `live_scanner.py` frozen pin updated to its verified current hash | `tests/lbs1_support.py`, `docs/releases/v3.1.0/frozen_artifacts.sha256` |

### Verification

Two distinct suites are reported separately; they are not interchangeable.

- **Release suite** — 17 files: the 13 `tests/test_lbs1_*.py` files plus
  `test_scan_audit.py`, `test_scan_engine_process_only.py`, `test_inconclusive_handling.py`
  and `test_unified_dashboard.py`. **369 tests** as of commit `8642e6a` (359 on
  2026-10-30). It contains neither the false-positive evidence gate nor the exhibition
  suite.
- **Full suite** — the whole `tests/` tree. **915 tests collected under pytest**;
  `unittest discover` collects **618** because it does not pick up the pytest-style LBS-1
  modules.

#### Current results — Windows 11 host, commit `8642e6a` (2026-11-07 / 2026-11-08)

| Suite | Result | Evidence log |
|---|---|---|
| Release suite (17 files, 369 tests) | **366 passed, 3 skipped, 0 failed** in 161.35 s | `docs/releases/v3.1.0/logs/windows_release_suite_20261107.log` |
| Full suite, pytest (915 collected) | **900 passed, 15 skipped, 0 failed**, 25 subtests, in 519.24 s | `docs/releases/v3.1.0/logs/windows_full_suite_20261107.log` |
| Full suite, unittest (618 tests) | **Ran 618 tests, OK (skipped=1)** in 406.592 s | `docs/releases/v3.1.0/logs/windows_unittest_20261107.log` |
| False-positive evidence gate (119 tests, outside the release suite) | **119 passed, 25 subtests passed, 0 failed** in 9.04 s (2026-11-08) | `docs/releases/v3.1.0/logs/windows_fp_evidence_gate_20261108.log` |
| Exhibition suite (51 tests, outside the release suite) | **51 passed, 0 failed** in three consecutive runs (71.54 s, 38.03 s, 46.97 s) | `docs/releases/v3.1.0/logs/windows_exhibition_suite_20261107.log`, `…_repeat_run2_20261107.log`, `…_repeat_run3_20261107.log` |
| Frozen Windows isolation (16 tests) | **16 passed, 0 failed** in 21.21 s | `docs/releases/v3.1.0/logs/windows_frozen_isolation_20261107.log` |

The release suite grew by 10 tests in `8642e6a`: 6 `TestLegacyRecordBackwardCompatibility`
tests in `tests/test_scan_audit.py` and 4 `TestEvidenceBasedVerdictContract` tests in
`tests/test_inconclusive_handling.py`. Both files are inside the 17-file release suite, so
the older **357 passed, 2 skipped** figure no longer describes it.

Skip accounting (no skip decorator was added, removed or weakened):

- Release suite, 3 skips: `tests/test_lbs1_inotify.py:134` and `:148`
  (`inotify requires Linux`), and `tests/test_scan_audit.py:270`
  (`Tk unavailable: Can't find a usable init.tcl` — an environmental Python 3.14 /
  Tk 8.6.15 flake, not a platform contract).
- Full suite, 15 skips: the same 2 inotify tests, 12 environmental Tk guards in
  `tests/test_command_center.py::TestCommandCenter3DCanvas` (all 12 pass in a fresh
  process: `12 passed in 0.70s`), and 1 symlink-privilege guard
  (`tests/test_integrity_upgrade.py:91`). The legitimate non-Tk skip baseline is 3.

Timing provenance: the full pytest run (16:37 IST) and unittest run (16:44 IST) executed on
the working tree that was recorded as commit `8642e6a` at 16:58 IST; the tracked tree was
verified clean against `HEAD` afterwards. The release-suite re-run (17:16 IST) executed
after the commit. The FP evidence gate was re-run on 2026-11-08.

#### Kali Linux 2026.1 — last verified 2026-10-30, NOT re-verified for `8642e6a`

| Environment | Result |
|---|---|
| Kali 2026.1 (guest VM), 2026-10-30 | **355 passed, 4 skipped, 0 failed** in 306.34 s — historical, against the then-359-test release suite |

Kali was **not** re-run for commit `8642e6a`. No current Kali number is claimed. The
release suite has since grown by 10 tests, so 355/4/0 does not describe the present tree.
The 2026-10-30 Kali evidence is preserved byte-for-byte under
`docs/releases/v3.1.0/` and labelled historical there.

#### Earlier Windows runs — historical (2026-10-30), superseded

| Environment | Result |
|---|---|
| Windows 11 (host) | 357 passed, 2 skipped, 0 failed in 188.97 s |
| Windows 11 (earlier run) | 356 passed, 3 skipped, 0 failed in 167.12 s (one Tk-dependent test skipped: no display) |
| Windows 11 (alternate run) | 355 passed, 3 skipped, **1 failed** — Tk teardown flake (`invalid command name "tcl_findLibrary"`) in `test_dashboard_3d_core_live_state_transitions`; passes in isolation |

These three runs are retained as historical evidence. The single failure in the alternate
run is preserved in the report and was not hidden; it is an environmental Tk teardown
flake, and the test passes in isolation.

#### Additional verification (2026-10-30, historical)

- Five mocked failure scenarios (process extraction, model load, NaN vector, missing
  sensors, ML exception) all ended non-`SAFE` with no fabricated probability.
- Filesystem CUSTOM scan on a harmless fixture: 3 files, 0 errors, `SAFE`, p = 0.32;
  34.3 s of the 36.9 s total was one-time sklearn warm-up.
- GUI QUICK scan on Kali: 4/19 sensors unavailable → `INCONCLUSIVE — LIMITED COVERAGE`.

#### Frozen artifacts

`sha256sum -c docs/releases/v3.1.0/frozen_artifacts.sha256` passes **9/9** against the
current tree. The frozen set is unchanged (the same nine paths recorded in
`docs/releases/v3.1.0/environment.txt`); exactly one entry was re-pinned because
`scanner/live_scanner.py` was extended by the authorized catalog-signature implementation:

| Artifact | Current SHA-256 (prefix) | Status |
|---|---|---|
| `models/saved_model.pkl` | `936d9e3f…` | unchanged |
| `models/scaler.pkl` | `d993e26a…` | unchanged |
| `models/metrics.json` | `8a24b01a…` | unchanged |
| `ml/predictor.py` | `4b4f9c90…` | unchanged |
| `scanner/live_scanner.py` | **`162a7497…`** | re-pinned (was `fe34386f…` on 2026-10-30) |
| `scanner/linux_processes.py` | `5d8f1fbf…` | unchanged |
| `scanner/linux_telemetry.py` | `4c26e7ea…` | unchanged |
| `tests/test_lbs1_processes.py` | `45ddedaf…` | unchanged |
| `LINUX_LBS1_IMPLEMENTATION_PLAN.md` | `38a40ed2…` | unchanged |

The five pins in `tests/lbs1_support.py` (`FROZEN_WINDOWS_HASHES`) were kept in parity.
The 19-feature ordering and the 0.50/0.90 thresholds were re-verified unchanged.
`docs/releases/v3.1.0/FINAL_DEMO_REPORT.md` still quotes `fe34386f…`; it is preserved
unchanged as historical evidence of the 2026-10-30 tree and is explicitly labelled as such
in the evidence README.

### ML baseline disclosure

The bundled model is a 100-tree Random Forest over 19 synthetic, Windows/Volatility-oriented
behavioral features. Stored metrics (`accuracy` 0.9567, `precision` 0.9550, `recall` 0.9795,
`F1` 0.9671, `ROC-AUC` 0.9483) are **in-distribution synthetic test results**. The legacy
40/40 benchmark is a bimodal synthetic artifact. Linux vectors are partly zeroed or
substituted, so Linux probabilities are out-of-distribution extrapolations. **No real-world
ransomware detection accuracy is claimed for any platform.** No real ransomware or
malicious sample was used in producing this release.

### Known limitations

- **Certificate revocation is not checked.** The crypt32 fallback verifies the signature
  digest, catalog membership and the certificate chain, but performs no CRL/OCSP check.
  This is disclosed in the dashboard `Signature verifier` line for the `chain_fallback`
  state. The caveat is **not** carried into exported incident reports or report exporters,
  which do not render `signature_verifier_state`; a reader of an exported report alone
  would not see it.
- **Kali was not re-verified for commit `8642e6a`.** The 355/4/0 result is from 2026-10-30
  against the then-359-test release suite. The catalog-signed verification path is
  Windows-only and was exercised on Windows only.
- Kali GUI was verified on a headless Xvfb display via screenshots and xdotool, not on a
  physical desktop with a compositor.
- Linux `QUICK`/`FULL` scans are `INCONCLUSIVE` by design while 4–5 Windows-only sensors
  are missing; `PROCESS` and `CUSTOM` scans can complete when all inputs succeed.
- `THREATS (24H)` mixes `[SIMULATION]` alerts, legacy scan alerts and clock-skewed
  records; `RECENT SOC EVENTS` shows time-of-day without a date. Simulation entries are
  labelled; none is presented as a real detection.
- No native Ubuntu validation (C0) was performed. macOS remains code-ready, unverified.
- No Linux or Windows binary is attached to v3.1.0. The existing v3.0.0 Windows executable
  predates the process-only fix **and** the catalog-signed verification work.
- The 12 Tk-related full-suite skips on Windows are environmental (Python 3.14 / Tk 8.6.15
  interpreter teardown when many Tk roots are created in one process), not platform
  contracts. They pass in a fresh process. No skip decorator was added or weakened to
  obtain the reported numbers.

### Compatibility and upgrade notes

- The existing `v3.0.0` tag and GitHub release are **untouched**. v3.1.0 builds on that
  commit through `14753bb` → `8642e6a` on branch `release/v3.1.0`; `8642e6a` is local and
  has not been pushed, tagged or published.
- **Alert store:** unchanged. No alert-schema change and no migration is required.
- **Scan-audit store (`scan_audit_history.json`):** two additive keys were introduced,
  `detection_evidence` and `signature_verifier_state`. No migration step is required —
  legacy files load and append unchanged, missing keys are filled as `None`, and the GUI
  helpers render legacy records without inventing evidence (6 regression tests in
  `tests/test_scan_audit.py`). `schema_version` is written but is not validated on read, so
  older and newer records coexist in one file.
- `requirements.txt` and `requirements-linux.txt` are unchanged. No new dependency was
  added; catalog and chain verification use the existing `ctypes`/crypt32 bindings.
- `APP_VERSION` is now `3.1.0`; the version is visible in the sidebar and Settings > About.

---

## v2.0.0-GA — Cross-Platform Hardening & Telemetry Integrity

**Release**: Version 2.0.0-GA
**Codename**: Cross-Platform Hardening & Telemetry Integrity
**Release Date**: October 25, 2026

### Highlights

SentinelML V2 brings robust multi-platform execution to behavioral ransomware defense. This release expands support beyond Windows to Linux environments while enforcing strict verification standards: **unsupported or missing operating system telemetry is never masked as a false "SAFE" verdict.**

## What's New in V2.0

### 1. Cross-Platform Platform Adapter Layer
- Introduced `utils/platform_adapter.py` abstracting OS-specific primitives:
  - Single-instance locking: Win32 named Mutex on Windows, POSIX `fcntl.flock` on Linux and macOS.
  - Window icon management: Supports native `.ico` on Windows and `.png` via Tkinter `iconphoto()` on Linux/macOS.
  - Autostart registry/service persistence: Windows Registry Run keys, Linux XDG `.desktop` entries, macOS LaunchAgents.
  - Path resolution: Fully normalized using `pathlib.Path` with platform-appropriate application data directories (`%APPDATA%`, `~/.local/share/sentinelml`, `~/Library/Application Support/SentinelML`).

### 2. Telemetry Fidelity & The `INCONCLUSIVE` Scan State
- Explicit tracking of behavioral feature availability per operating system.
- On Linux and macOS, where system-wide file handles, registry hooks, and Windows Defender tampering are architecturally unavailable, the scan engine deterministically transitions to `ScanState.INCONCLUSIVE` instead of declaring a clean system.
- Full UI integration of the `INCONCLUSIVE` state across the **Dashboard**, **Scan Visualizer**, **Threat Log**, and **Report Exporters**.

### 3. Linux Kernel Thread & Process Filtering
- Eliminated false positives on Linux by filtering internal kernel threads (`PID <= 2`, `PPID in {0, 1, 2, 4}`, and bracketed daemons like `[kworker/*]`).
- Adapted cryptographic module detection to inspect `.so` shared libraries (`libcrypto.so`, `libssl.so`, `libgcrypt.so`).

### 4. Preserved Artifacts & Models
- Retained the existing 100-estimator scikit-learn Random Forest model (`models/saved_model.pkl`) and `StandardScaler` (`models/scaler.pkl`).
- Maintained exact 19-feature ordering and decision thresholds ($p < 0.50$ Low, $0.50 \le p < 0.90$ Warning, $p \ge 0.90$ Critical).
- Preserved `tests/benchmark_results.json` without modification.
- Retained all 3D animations, the interactive shield canvas, and the SentinelAI advisory panel.

## Benchmark & Detection Performance Disclosures

### Synthetic Benchmark Performance
- Evaluated on 40 controlled test profiles (20 Benign system templates, 20 Synthetic Ransomware family profiles):
  - **Windows Telemetry**: 40/40 (100% Accuracy)
  - **Linux Telemetry (4 unavailable features zeroed)**: 40/40 (100% Accuracy)

### Real-World Evasion Limitations
- **Synthetic vs. Wild Malware**: The 100% benchmark score demonstrates functional consistency against known behavioral templates. In the wild, sophisticated ransomware employing in-memory evasion, kernel exploits, or low-entropy chunked encryption may evade user-space heuristics.
- **User-Space Scope**: SentinelML operates at Ring-3 user space. It does not replace kernel-level endpoint detection and response (EDR) or hardware-enforced protection.

## Known Platform Limitations

1. **Linux**:
   - Clean scans will report `INCONCLUSIVE — LIMITED COVERAGE` rather than `SAFE` because system-wide file handles and registry telemetry cannot be collected without Windows kernel APIs.
   - Requires `libfuse2` when executing the AppImage on newer Ubuntu distributions.
2. **macOS**:
   - Build scripts and platform adapters are code-ready, but binary runtime on physical Apple hardware remains unverified. Notarization is required for distribution outside of developer mode.
3. **Windows**:
   - Sequential batch execution of multiple Tkinter test windows under Python 3.14 can cause Tkinter interpreter teardown races. All tests pass with 100% reliability when run individually.
