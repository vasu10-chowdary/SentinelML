"""
SentinelML — clean-host false-positive WARNING regression tests.

Observed issue (Windows, normal host): QUICK scans produced SYSTEM WARNING.
The frozen model was trained on synthetic Gaussians whose benign ranges do not
match live telemetry (system-wide handles and loaded crypto DLLs are one to two
orders of magnitude higher in reality), so clean hosts sit at p ~= 0.50-0.52,
straddling the 0.50 warning boundary.

Corrections covered here:
  1. General-purpose cmd.exe is no longer counted as shadow-copy tampering.
  2. Kernel/protected processes are no longer counted by thread-count proxies.
  3. Signed Defender platform binaries are no longer staged-executable hits.
  4. A borderline model WARNING (0.50 <= p < 0.90) is only reported when an
     independent behavioral indicator exists; otherwise it is withheld as
     INCONCLUSIVE (never SAFE). CRITICAL (p >= 0.90) is unchanged.
"""

import ctypes
import os
import struct
import sys
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest import mock

import numpy as np

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from gui.pages.dashboard import DashboardPage
from scanner import live_scanner as FP
from scanner.live_scanner import FEATURE_NAMES, LiveScanner
from scanner.scan_engine import ScanEngine, ScanResult, ScanState, ScanType
from utils.scan_audit import classify_outcome

# Feature order (see scanner/live_scanner.py):
#  0 total_processes | 1 suspicious_process_count | 2 avg_entropy | 3 max_entropy
#  4 high_entropy_region_count | 5 malfind_injection_count | 6 crypto_dll_count
#  7 cmd_vssadmin_count | 8 network_connection_count | 9 unique_external_ips
# 10 file_handle_count | 11 registry_handle_count | 12 orphan_process_count
# 13 powershell_process_count | 14 unsigned_module_count | 15 suspicious_mutex_count
# 16 abnormal_privilege_count | 17 suspicious_thread_count | 18 defender_tampering_count

# Captured on the normal Windows host after the extractor corrections: the two
# cmd.exe false positives and the five Defender platform hits are now zero.
CLEAN_HOST_VECTOR = [
    334, 0, 4.5844, 6.0954, 0, 0, 155, 0, 203, 60,
    89223, 53, 23, 0, 0, 16, 4, 2, 0,
]

# Synthetic training-family ransomware vector (WannaCry-like distributions).
ATTACK_VECTOR = [
    92, 3, 7.1, 7.85, 22, 8, 8, 4, 85, 35,
    650, 145, 5, 1, 6, 2, 3, 15, 1,
]


def vector_with(name, value):
    """Return the clean host vector with one feature overridden."""
    vec = list(CLEAN_HOST_VECTOR)
    vec[FEATURE_NAMES.index(name)] = value
    return vec


class _FakeProc:
    """Minimal process proxy matching the fields LiveScanner consumes."""

    def __init__(self, pid=0, name="", exe="", threads=0, cmdline=None,
                 exe_status=None, ppid=900):
        self.info = {
            "pid": pid,
            "name": name,
            "exe": exe,
            "num_threads": threads,
            "num_handles": 0,
            "ppid": ppid,
        }
        if exe_status is not None:
            self.info["exe_status"] = exe_status
        self.pid = pid
        self._cmdline = list(cmdline or [])

    def cmdline(self):
        return list(self._cmdline)


class TestExtractorFalseSignals(unittest.TestCase):
    def setUp(self):
        self.scanner = LiveScanner()

    def test_plain_cmd_exe_is_not_shadow_copy_tampering(self):
        procs = [
            _FakeProc(pid=100, name="cmd.exe", cmdline=["cmd.exe"]),
            _FakeProc(pid=101, name="cmd.exe", cmdline=["cmd.exe", "/k", "dir"]),
        ]
        self.assertEqual(self.scanner._count_vssadmin_procs(procs), 0.0)

    def test_shadow_copy_command_is_still_detected(self):
        procs = [
            _FakeProc(
                pid=102,
                name="cmd.exe",
                cmdline=["cmd.exe", "/c", "vssadmin delete shadows /all /quiet"],
            )
        ]
        self.assertEqual(self.scanner._count_vssadmin_procs(procs), 1.0)

    def test_vssadmin_binary_is_still_detected(self):
        procs = [_FakeProc(pid=103, name="vssadmin.exe")]
        self.assertEqual(self.scanner._count_vssadmin_procs(procs), 1.0)

    def test_kernel_system_process_is_not_counted_by_thread_proxies(self):
        procs = [
            _FakeProc(pid=4, name="System", threads=455),
            _FakeProc(pid=5000, name="chrome.exe", threads=60),
        ]
        self.assertEqual(self.scanner._count_high_thread_procs(procs, 50), 1.0)
        self.assertEqual(self.scanner._count_high_thread_procs(procs, 100), 0.0)

    def test_defender_platform_binary_is_not_a_staged_executable(self):
        procs = [
            _FakeProc(
                pid=6000,
                name="MsMpEng.exe",
                exe=r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.25010.7-0\MsMpEng.exe",
            )
        ]
        self.assertEqual(self.scanner._count_suspicious_path_procs(procs), 0.0)

    def test_user_staged_executable_is_still_counted(self):
        procs = [
            _FakeProc(pid=6001, name="dropper.exe", exe=r"C:\Users\vasur\Downloads\dropper.exe"),
            _FakeProc(pid=6002, name="stage.exe", exe=r"C:\ProgramData\stage.exe"),
        ]
        self.assertEqual(self.scanner._count_suspicious_path_procs(procs), 2.0)


class TestEvidenceGate(unittest.TestCase):
    """Engine-level decisions for a normal host versus a malicious vector."""

    @staticmethod
    def _run(vector, probability, verdict, scan_origin="LIVE_HOST_SCAN"):
        engine = ScanEngine()
        features = np.array([vector], dtype=float)

        def fake_processes(result, target_directories=None):
            result._features = features
            result.processes_analyzed = int(vector[0])
            return True

        def fake_ml(result):
            result.ml_executed = True
            result.ml_probability = probability
            result.ml_prediction = verdict
            result.threat_level = verdict
            return True

        with mock.patch.object(engine, "_scan_processes", side_effect=fake_processes), \
                mock.patch.object(engine, "_run_ml_analysis", side_effect=fake_ml):
            return engine.scan(ScanType.PROCESS, scan_origin=scan_origin)

    def test_recorded_clean_host_borderline_warning_is_withheld(self):
        result = self._run(CLEAN_HOST_VECTOR, 0.52, "WARNING")

        self.assertEqual(result.state, ScanState.INCONCLUSIVE)
        self.assertTrue(result.is_inconclusive)
        self.assertEqual(result.threat_level, "INCONCLUSIVE")
        # The raw model verdict is preserved for audit, never rewritten.
        self.assertEqual(result.ml_prediction, "WARNING")
        self.assertAlmostEqual(result.ml_probability, 0.52, places=4)
        self.assertFalse(result.was_successful())
        self.assertIn("no corroborating behavioral indicator", result.inconclusive_reason)

        unified = result.get_unified_classification()
        self.assertEqual(unified["level"], "INCONCLUSIVE")
        self.assertFalse(unified["is_clean"])

        classification, _ = classify_outcome(result, "completed")
        self.assertEqual(classification, "INCONCLUSIVE")
        self.assertNotEqual(classification, "SAFE")

    def test_below_boundary_stays_safe(self):
        result = self._run(CLEAN_HOST_VECTOR, 0.49, "SAFE")
        self.assertEqual(result.state, ScanState.SAFE)

    def test_critical_probability_is_not_gated(self):
        result = self._run(CLEAN_HOST_VECTOR, 0.95, "CRITICAL")
        self.assertEqual(result.state, ScanState.THREAT_DETECTED)
        self.assertEqual(result.get_unified_classification()["level"], "CRITICAL")

    def test_attack_vector_still_warns(self):
        result = self._run(ATTACK_VECTOR, 0.52, "WARNING")
        self.assertEqual(result.state, ScanState.THREAT_DETECTED)
        self.assertEqual(result.get_unified_classification()["level"], "WARNING")

    def test_each_independent_indicator_preserves_warning(self):
        cases = [
            ("high_entropy_region_count", 1),
            ("malfind_injection_count", 1),
            ("cmd_vssadmin_count", 1),
            ("defender_tampering_count", 1),
            ("unsigned_module_count", 1),
            ("max_entropy", 7.1),
        ]
        for name, value in cases:
            with self.subTest(indicator=name):
                result = self._run(vector_with(name, value), 0.52, "WARNING")
                self.assertEqual(result.state, ScanState.THREAT_DETECTED)
                self.assertTrue(ScanEngine._warning_corroboration(result))

    def test_withheld_result_is_presented_without_sensor_language(self):
        result = self._run(CLEAN_HOST_VECTOR, 0.52, "WARNING")
        cls = DashboardPage.__new__(DashboardPage)._classify_result(
            "INCONCLUSIVE", 0.52, result
        )
        self.assertEqual(cls["tag"], "INCONCLUSIVE")
        self.assertIn("verdict withheld", cls["desc"])
        self.assertIn("no corroborating behavioral evidence", cls["desc"])
        self.assertIn("ML prediction: WARNING (model output only)", cls["desc"])
        self.assertNotIn("0 of 19 sensors unavailable", cls["desc"])


class TestWithheldVerdictPresentation(unittest.TestCase):
    """The withheld verdict is a completed analysis, not an error or a threat."""

    @classmethod
    def setUpClass(cls):
        import customtkinter as ctk

        cls.root = ctk.CTk()
        cls.root.withdraw()
        cls.page = DashboardPage(cls.root, config={})

    @classmethod
    def tearDownClass(cls):
        cls.root.destroy()

    def test_withheld_verdict_renders_completion_not_error(self):
        result = TestEvidenceGate._run(CLEAN_HOST_VECTOR, 0.52, "WARNING")
        with mock.patch.object(self.page, "_record_scan_history") as record:
            self.page._on_scan_complete("INCONCLUSIVE", result.ml_probability, result)

        self.assertEqual(record.call_args.kwargs["outcome"], "completed")
        self.assertEqual(self.page._threat_level, "INCONCLUSIVE")
        self.assertEqual(self.page._risk_level_label.cget("text"), "INCONCLUSIVE")

        desc = self.page._status_desc.cget("text")
        self.assertIn("verdict withheld", desc)
        self.assertIn("ML prediction: WARNING (model output only)", desc)
        self.assertNotIn("0 of 19 sensors unavailable", desc)
        self.assertNotIn("ANALYSIS_ERROR", desc)

        self.assertEqual(
            self.page._stage_badge.cget("text"),
            "STAGE: COMPLETE \u2014 VERDICT WITHHELD",
        )
        self.assertEqual(
            self.page._active_path_label.cget("text"),
            "Analysis completed \u2013 borderline model output could not be corroborated.",
        )
        self.assertEqual(self.page._threats_detected, 0)
        self.assertEqual(self.page._core_3d.state, "INCONCLUSIVE")


class TestProcessLifetimeCandidates(unittest.TestCase):
    """Regression 1-2: only an unreadable live process is an injection candidate."""

    def setUp(self):
        self.scanner = LiveScanner()

    def test_vanished_process_is_not_a_hollowing_candidate(self):
        procs = [_FakeProc(pid=7001, name="flash.exe", exe="", exe_status="not_found")]
        self.assertEqual(self.scanner._count_hollow_procs(procs), 0.0)
        self.assertEqual(self.scanner.get_detection_evidence(), {})

    def test_readable_process_is_not_a_hollowing_candidate(self):
        procs = [_FakeProc(
            pid=7002, name="notepad.exe",
            exe=r"C:\Windows\System32\notepad.exe", exe_status="ok",
        )]
        self.assertEqual(self.scanner._count_hollow_procs(procs), 0.0)
        self.assertEqual(self.scanner.get_detection_evidence(), {})

    def test_access_denied_stays_a_candidate_and_is_not_reported_as_proof(self):
        procs = [_FakeProc(pid=7003, name="locked.exe", exe="", exe_status="access_denied")]
        self.assertEqual(self.scanner._count_hollow_procs(procs), 1.0)
        rows = self.scanner.get_detection_evidence()["malfind_injection_count"]
        self.assertEqual(rows[0]["pid"], 7003)
        self.assertEqual(rows[0]["reason"], "image path unreadable (access_denied)")
        for word in ("confirmed", "proof", "verified injection"):
            self.assertNotIn(word, rows[0]["reason"].lower())

    def test_unclassified_status_is_still_a_candidate(self):
        # A proxy with no exe_status at all (non-Windows psutil path) keeps the
        # pre-existing candidate behaviour: detection is not weakened.
        procs = [_FakeProc(pid=7004, name="unknown.exe", exe="")]
        self.assertEqual(self.scanner._count_hollow_procs(procs), 1.0)
        self.assertEqual(
            self.scanner.get_detection_evidence()["malfind_injection_count"][0]["reason"],
            "image path unreadable (unknown)",
        )

    def test_vanished_and_readable_are_never_counted_together(self):
        procs = [
            _FakeProc(pid=7010, name="a.exe", exe="", exe_status="not_found"),
            _FakeProc(pid=7011, name="b.exe", exe=r"C:\Windows\b.exe", exe_status="ok"),
            _FakeProc(pid=7012, name="c.exe", exe="", exe_status="access_denied"),
        ]
        self.assertEqual(self.scanner._count_hollow_procs(procs), 1.0)
        self.assertEqual(
            [r["pid"] for r in self.scanner.get_detection_evidence()["malfind_injection_count"]],
            [7012],
        )

    def test_path_error_codes_are_classified(self):
        self.assertEqual(FP._classify_path_error(5), "access_denied")
        for code in (2, 3, 87, 161, 1508):
            self.assertEqual(FP._classify_path_error(code), "not_found")
        self.assertEqual(FP._classify_path_error(1359), "unknown")

    @unittest.skipUnless(sys.platform == "win32", "Windows-only snapshot check")
    def test_live_snapshot_uses_only_the_documented_exe_status_vocabulary(self):
        snapshot = FP._get_fast_process_snapshot()
        self.assertTrue(snapshot, "expected a non-empty process snapshot")
        allowed = {"ok", "not_found", "access_denied", "unknown"}
        for proxy in snapshot:
            entry = proxy.info
            self.assertIn(entry.get("exe_status"), allowed)
            if entry.get("exe"):
                self.assertEqual(entry.get("exe_status"), "ok")


class TestStagedExecutableSignature(unittest.TestCase):
    """Regression 3-6: the directory selects candidates, the signature decides."""

    VENDOR_PATHS = [
        r"C:\ProgramData\HP\Telemetry\collectors\hp-data-retriever.exe",
        r"C:\ProgramData\BraveSoftware\BraveUpdate\brave_updater.exe",
        r"C:\ProgramData\Microsoft\Windows Defender\Platform\MpCmdRun.exe",
        r"C:\ProgramData\MongoDB\Server\8.0\bin\mongod.exe",
    ]

    def setUp(self):
        self.scanner = LiveScanner()

    def _count(self, procs, status, signer=""):
        with mock.patch.object(self.scanner, "_classify_signature",
                               return_value=(status, signer)) as verifier:
            count = self.scanner._count_suspicious_path_procs(procs)
        return count, verifier

    def test_validly_signed_vendor_binaries_are_not_counted(self):
        procs = [
            _FakeProc(pid=8000 + i, name=Path(p).name, exe=p)
            for i, p in enumerate(self.VENDOR_PATHS)
        ]
        count, verifier = self._count(procs, FP.SIG_VALID, "HP Inc.")
        self.assertEqual(count, 0.0)
        self.assertEqual(verifier.call_count, len(self.VENDOR_PATHS) - 1)
        self.assertEqual(self.scanner.get_detection_evidence(), {})

    def test_unsigned_candidate_is_counted_with_identity(self):
        procs = [_FakeProc(pid=8010, name="stage.exe", exe=r"C:\ProgramData\stage.exe")]
        count, _ = self._count(procs, FP.SIG_UNSIGNED)
        self.assertEqual(count, 1.0)
        row = self.scanner.get_detection_evidence()["unsigned_module_count"][0]
        self.assertEqual(row["pid"], 8010)
        self.assertEqual(row["signature_status"], "unsigned")
        self.assertEqual(row["reason"], "staged path and unsigned")

    def test_invalid_signature_is_counted_and_keeps_the_signer(self):
        procs = [_FakeProc(pid=8020, name="dropper.exe", exe=r"C:\Users\vasur\Downloads\dropper.exe")]
        count, _ = self._count(procs, FP.SIG_INVALID, "Evil Corp")
        self.assertEqual(count, 1.0)
        row = self.scanner.get_detection_evidence()["unsigned_module_count"][0]
        self.assertEqual(row["signature_status"], "signature_invalid")
        self.assertEqual(row["signer"], "Evil Corp")

    def test_unavailable_signature_is_counted_and_classified_separately(self):
        procs = [_FakeProc(pid=8030, name="tmp.exe", exe=r"C:\Users\Public\tmp.exe")]
        count, _ = self._count(procs, FP.SIG_UNAVAILABLE)
        self.assertEqual(count, 1.0)
        row = self.scanner.get_detection_evidence()["unsigned_module_count"][0]
        self.assertEqual(row["signature_status"], "signature_unavailable")
        self.assertNotEqual(row["signature_status"], "unsigned")

    def test_unsigned_and_signed_mixed_set_counts_only_the_unsigned(self):
        procs = [
            _FakeProc(pid=8040, name="hp.exe", exe=self.VENDOR_PATHS[0]),
            _FakeProc(pid=8041, name="bad.exe", exe=r"C:\ProgramData\bad.exe"),
        ]
        results = {self.VENDOR_PATHS[0]: (FP.SIG_VALID, "HP Inc."),
                   r"C:\ProgramData\bad.exe": (FP.SIG_UNSIGNED, "")}
        with mock.patch.object(self.scanner, "_classify_signature",
                               side_effect=lambda p: results[p]):
            self.assertEqual(self.scanner._count_suspicious_path_procs(procs), 1.0)
        rows = self.scanner.get_detection_evidence()["unsigned_module_count"]
        self.assertEqual([r["pid"] for r in rows], [8041])

    def test_path_outside_a_staging_directory_is_never_a_candidate(self):
        procs = [_FakeProc(pid=8050, name="app.exe", exe=r"C:\Program Files\Acme\app.exe")]
        count, verifier = self._count(procs, FP.SIG_UNSIGNED)
        self.assertEqual(count, 0.0)
        verifier.assert_not_called()


class TestAuthenticodeVerificator(unittest.TestCase):
    """WinVerifyTrust result codes map onto the four documented statuses."""

    def setUp(self):
        handle, self.path = tempfile.mkstemp(suffix=".exe")
        os.close(handle)
        self.addCleanup(lambda: os.path.exists(self.path) and os.remove(self.path))

    def _classify(self, code, signer="", platform="win32", capability="available"):
        """Deterministic classification of one WinVerifyTrust result code."""
        with mock.patch.dict(FP._SIGNATURE_CACHE, {}, clear=True), \
                mock.patch.object(FP, "sys") as sys_mock, \
                mock.patch.object(FP, "signature_verifier_state", return_value=capability), \
                mock.patch.object(FP, "_wintrust_signer", return_value=signer), \
                mock.patch.object(FP, "_wintrust_verify", return_value=code) as verify:
            sys_mock.platform = platform
            return FP._verify_executable_signature(self.path), verify

    def test_zero_result_is_signed_valid_with_signer(self):
        (status, got_signer), _ = self._classify(0, signer="HP Inc.")
        self.assertEqual(status, FP.SIG_VALID)
        self.assertEqual(got_signer, "HP Inc.")

    def test_no_signature_result_is_unsigned(self):
        (status, _), _ = self._classify(FP._TRUST_E_NOSIGNATURE)
        self.assertEqual(status, FP.SIG_UNSIGNED)

    def test_certificate_errors_are_signature_invalid(self):
        for code in sorted(FP._TRUST_E_INVALID_CODES):
            with self.subTest(code=hex(code)):
                (status, _), _ = self._classify(code, signer="Contoso")
                self.assertEqual(status, FP.SIG_INVALID)

    def test_broken_trust_provider_is_signature_unavailable(self):
        for code in sorted(FP._TRUST_PROVIDER_BROKEN_CODES):
            with self.subTest(code=hex(code)):
                (status, _), _ = self._classify(code)
                self.assertEqual(status, FP.SIG_UNAVAILABLE)

    def test_unrecognised_result_is_signature_unavailable(self):
        (status, _), _ = self._classify(0xDEADBEEF)
        self.assertEqual(status, FP.SIG_UNAVAILABLE)

    def test_non_windows_and_missing_file_are_signature_unavailable(self):
        (status, _), verify = self._classify(0, platform="linux")
        self.assertEqual(status, FP.SIG_UNAVAILABLE)
        verify.assert_not_called()

        with mock.patch.dict(FP._SIGNATURE_CACHE, {}, clear=True):
            missing = os.path.join(tempfile.gettempdir(), "fp-definitely-missing.exe")
            self.assertEqual(FP._verify_executable_signature(missing),
                             (FP.SIG_UNAVAILABLE, ""))

    def test_unusable_verifier_never_reports_a_binary_as_unsigned(self):
        (status, _), verify = self._classify(0, capability="unavailable")
        self.assertEqual(status, FP.SIG_UNAVAILABLE)
        verify.assert_not_called()

    @unittest.skipUnless(sys.platform == "win32", "native WinVerifyTrust is Windows-only")
    def test_verification_state_handle_is_closed(self):
        state_actions = []

        class _FakeWintrustDll:
            def WinVerifyTrust(self, hwnd, action_id, data_ref):
                data = data_ref._obj
                state_actions.append(data.dwStateAction)
                data.hWVTStateData = 0x1234
                return 0

        with mock.patch.object(FP, "_get_wintrust", return_value=_FakeWintrustDll()):
            code = FP._wintrust_verify(self.path)

        self.assertEqual(code, 0)
        self.assertEqual(
            state_actions,
            [FP._WTD_STATEACTION_VERIFY, FP._WTD_STATEACTION_CLOSE],
        )

    @unittest.skipUnless(sys.platform == "win32", "native WinVerifyTrust is Windows-only")
    def test_state_handle_is_closed_even_when_verification_raises(self):
        state_actions = []

        class _BoomDll:
            def WinVerifyTrust(self, hwnd, action_id, data_ref):
                data = data_ref._obj
                state_actions.append(data.dwStateAction)
                data.hWVTStateData = 0x4321
                if len(state_actions) == 1:
                    raise OSError("simulated failure")
                return 0

        with mock.patch.object(FP, "_get_wintrust", return_value=_BoomDll()):
            with self.assertRaises(OSError):
                FP._wintrust_verify(self.path)

        self.assertEqual(
            state_actions,
            [FP._WTD_STATEACTION_VERIFY, FP._WTD_STATEACTION_CLOSE],
        )

    def test_results_are_cached_per_path(self):
        with mock.patch.dict(FP._SIGNATURE_CACHE, {}, clear=True), \
                mock.patch.object(FP, "sys") as sys_mock, \
                mock.patch.object(FP, "signature_verifier_state", return_value="available"), \
                mock.patch.object(FP, "_wintrust_signer", return_value="Contoso"), \
                mock.patch.object(FP, "_wintrust_verify", return_value=0) as verify:
            sys_mock.platform = "win32"
            first = FP._verify_executable_signature(self.path)
            second = FP._verify_executable_signature(self.path.upper())

        self.assertEqual(first, (FP.SIG_VALID, "Contoso"))
        self.assertEqual(second, first)
        self.assertEqual(verify.call_count, 1)

    def test_empty_path_is_signature_unavailable(self):
        self.assertEqual(FP._verify_executable_signature(""), (FP.SIG_UNAVAILABLE, ""))


class TestNtImagePathResolution(unittest.TestCase):
    """Service processes report \\Device\\HarddiskVolumeN paths that must resolve."""

    def test_openable_path_is_returned_unchanged(self):
        handle, path = tempfile.mkstemp(suffix=".exe")
        os.close(handle)
        self.addCleanup(lambda: os.path.exists(path) and os.remove(path))
        self.assertEqual(FP._resolve_dos_path(path), path)

    def test_plain_missing_path_is_returned_unchanged(self):
        path = os.path.join(tempfile.gettempdir(), "fp-missing-app.exe")
        self.assertEqual(FP._resolve_dos_path(path), path)

    def test_device_path_is_converted_with_the_drive_map(self):
        nt = r"\device\harddiskvolume9\programdata\vendor\tool.exe"
        dos = r"Z:\programdata\vendor\tool.exe"
        with mock.patch.object(FP, "_device_drive_map",
                               return_value={"device\\harddiskvolume9": "Z:"}), \
                mock.patch("os.path.isfile", side_effect=lambda p: p == dos):
            self.assertEqual(FP._resolve_dos_path(nt), dos)

    def test_unmappable_device_path_is_left_alone(self):
        nt = r"\device\harddiskvolume99\programdata\vendor\tool.exe"
        with mock.patch.object(FP, "_device_drive_map", return_value={}), \
                mock.patch("os.path.isfile", return_value=False):
            self.assertEqual(FP._resolve_dos_path(nt), nt)

    def test_device_form_and_dos_form_get_the_same_verdict(self):
        nt = r"\device\harddiskvolume9\programdata\vendor\tool.exe"
        dos = r"Z:\programdata\vendor\tool.exe"
        with mock.patch.object(FP, "_device_drive_map",
                               return_value={"device\\harddiskvolume9": "Z:"}), \
                mock.patch("os.path.isfile", side_effect=lambda p: p == dos), \
                mock.patch.dict(FP._SIGNATURE_CACHE, {}, clear=True), \
                mock.patch.object(FP, "_wintrust_verify", return_value=0) as verify, \
                mock.patch.object(FP, "_wintrust_signer", return_value="Vendor"), \
                mock.patch.object(FP, "signature_verifier_state", return_value="available"):
            device_verdict = FP._verify_executable_signature(nt)
            dos_verdict = FP._verify_executable_signature(dos)
        self.assertEqual(device_verdict, (FP.SIG_VALID, "Vendor"))
        self.assertEqual(dos_verdict, device_verdict)
        # One verification for both spellings: the cache key is the resolved path.
        self.assertEqual(verify.call_count, 1)

    @unittest.skipUnless(sys.platform == "win32", "drive map is Windows-only")
    def test_device_map_resolves_a_real_system_file_on_this_host(self):
        mapping = FP._device_drive_map()
        self.assertTrue(mapping, "expected at least one drive to map to a device name")
        device_key = next(iter(sorted(mapping)))
        drive = mapping[device_key]
        nt = "\\" + device_key + "\\windows\\system32\\kernel32.dll"
        self.assertFalse(os.path.isfile(nt), "NT form is not directly openable")
        self.assertEqual(FP._resolve_dos_path(nt), drive + "\\windows\\system32\\kernel32.dll")


class TestEvidencePersistence(unittest.TestCase):
    """Requirement 3: scanner evidence reaches ScanResult and the audit store."""

    EVIDENCE = {
        "unsigned_module_count": [{
            "feature": "unsigned_module_count", "pid": 8100, "name": "stage.exe",
            "exe": r"C:\ProgramData\stage.exe", "signature_status": "unsigned",
            "signer": "", "reason": "staged path and unsigned",
        }],
    }

    def test_scan_engine_copies_evidence_into_the_scan_result(self):
        engine = ScanEngine()

        class _StubScanner:
            def scan_system(self, target_directories=None, progress_callback=None,
                            cancel_checker=None):
                return np.array(list(CLEAN_HOST_VECTOR), dtype=float)

            def get_scan_stats(self):
                return {
                    "processes_scanned": 334,
                    "errors": 0,
                    "detection_evidence": {k: list(v) for k, v in TestEvidencePersistence.EVIDENCE.items()},
                    "signature_verifier_state": "unavailable",
                }

            def get_feature_availability(self):
                return {"malfind_injection_count": "GENUINE_MEASURED"}

        engine._process_scanner = _StubScanner()
        result = ScanResult(scan_type=ScanType.PROCESS, state=ScanState.SCAN_INCOMPLETE)
        self.assertTrue(engine._scan_processes(result))
        self.assertEqual(result.detection_evidence, self.EVIDENCE)
        self.assertEqual(result.signature_verifier_state, "unavailable")

    def test_audit_record_carries_evidence_and_stays_backward_compatible(self):
        from utils.scan_audit import _valid_record, build_audit_record

        result = ScanResult(scan_type=ScanType.PROCESS, state=ScanState.THREAT_DETECTED)
        result.ml_probability = 0.55
        result.detection_evidence = dict(self.EVIDENCE)
        result.signature_verifier_state = "available"

        record = build_audit_record(result, outcome="completed", scan_type="process")
        row = record["detection_evidence"]["unsigned_module_count"][0]
        self.assertEqual(
            {k: row[k] for k in ("feature", "pid", "process", "exe", "signature_status", "signer")},
            {"feature": "unsigned_module_count", "pid": 8100, "process": "stage.exe",
             "exe": r"C:\ProgramData\stage.exe", "signature_status": "unsigned", "signer": ""},
        )
        self.assertEqual(record["signature_verifier_state"], "available")
        self.assertTrue(_valid_record(record))

        legacy = {k: v for k, v in record.items()
                  if k not in ("detection_evidence", "signature_verifier_state")}
        legacy["audit_id"] = "AUD-legacy"
        self.assertTrue(_valid_record(legacy), "pre-existing records must still validate")

    def test_scan_without_evidence_records_an_empty_block(self):
        from utils.scan_audit import build_audit_record

        result = ScanResult(scan_type=ScanType.PROCESS, state=ScanState.SAFE)
        record = build_audit_record(result, outcome="completed", scan_type="process")
        self.assertEqual(record["detection_evidence"], {})
        self.assertEqual(record["signature_verifier_state"], "")

    def test_detail_view_renders_evidence_without_inventing_findings(self):
        page = DashboardPage.__new__(DashboardPage)
        lines = page._audit_evidence_lines({
            "detection_evidence": {
                "malfind_injection_count": [{
                    "feature": "malfind_injection_count", "pid": 7003,
                    "process": "locked.exe", "exe": "", "signature_status": None,
                    "signer": "", "reason": "image path unreadable (access_denied)",
                }],
            }
        })
        self.assertEqual(len(lines), 1)
        self.assertIn("malfind_injection_count", lines[0])
        self.assertIn("PID 7003", lines[0])
        self.assertIn("image path unreadable", lines[0])
        self.assertIn("signature not evaluated", lines[0])
        self.assertEqual(page._audit_evidence_lines({}), [])
        self.assertEqual(page._audit_evidence_lines({"detection_evidence": "corrupt"}), [])
        self.assertIn("UNAVAILABLE", page._signature_verifier_text("unavailable"))
        self.assertEqual(page._signature_verifier_text(None), "Not recorded")


class TestProtectedBehavioursUnchanged(unittest.TestCase):
    def test_borderline_simulation_warning_is_still_reported(self):
        result = TestEvidenceGate._run(
            CLEAN_HOST_VECTOR, 0.52, "WARNING", scan_origin="CONTROLLED_SIMULATION")
        self.assertEqual(result.state, ScanState.THREAT_DETECTED)
        self.assertEqual(result.get_unified_classification()["level"], "WARNING")

    def test_critical_is_never_gated_even_without_corroboration(self):
        result = TestEvidenceGate._run(CLEAN_HOST_VECTOR, 0.97, "CRITICAL")
        self.assertEqual(result.state, ScanState.THREAT_DETECTED)
        self.assertFalse(result.is_inconclusive)

    def test_evidence_rows_do_not_change_the_gate_decision(self):
        # The gate reads measured feature values, never the evidence block, so
        # persisting evidence cannot suppress or manufacture a detection.
        result = TestEvidenceGate._run(CLEAN_HOST_VECTOR, 0.52, "WARNING")
        result.detection_evidence = TestEvidencePersistence.EVIDENCE
        self.assertFalse(ScanEngine._warning_corroboration(result))
        self.assertEqual(result.state, ScanState.INCONCLUSIVE)

        corroborated = TestEvidenceGate._run(
            vector_with("unsigned_module_count", 1), 0.52, "WARNING")
        self.assertEqual(corroborated.state, ScanState.THREAT_DETECTED)
        self.assertTrue(ScanEngine._warning_corroboration(corroborated))


class TestSignedPeFixture(unittest.TestCase):
    """A synthetic PE carrying a real PKCS#7-shaped digest block."""

    def _pe_with_cert_table(self, directory, cert_entry):
        e_lfanew = 0x40
        optional = bytearray(240)
        optional[0:2] = (0x10B).to_bytes(2, "little")
        # IMAGE_DIRECTORY_ENTRY_SECURITY is entry 4 = byte 128 of the optional
        # header, and its "virtual address" is a raw file offset.
        optional[128:136] = cert_entry
        dos = bytearray(b"MZ" + bytes(0x3E))
        dos[0x3C:0x40] = e_lfanew.to_bytes(4, "little")
        image = bytearray(dos) + b"PE\0\0" + bytes(20) + optional
        image = image + bytes(max(0, directory - len(image)))
        return bytes(image)

    def _win_certificate(self, der, cert_type=2):
        return (len(der) + 8).to_bytes(4, "little") + (0x0200).to_bytes(2, "little") \
            + cert_type.to_bytes(2, "little") + der

    def test_digest_block_is_found_without_undocumented_structs(self):
        digest = bytes(range(32))
        sha256_oid = bytes.fromhex("0609608648016503040201")
        alg_id = b"\x30" + bytes([len(sha256_oid) + 2]) + sha256_oid + b"\x05\x00"
        octet = bytes([0x04, len(digest)]) + digest
        inner = alg_id + octet
        info = bytes([0x30, len(inner)]) + inner
        found = FP._find_signed_image_digest(info)
        self.assertEqual(found, ("SHA256", digest))

    def test_unrelated_oid_is_not_read_as_an_image_digest(self):
        self.assertIsNone(FP._find_signed_image_digest(
            bytes.fromhex("300a0609608648016503040201")))

    def test_unsupported_digest_algorithm_is_not_read_as_an_image_digest(self):
        # MD2 (1.3.14.7.1.1) is not in the mapping, so a signature using it is
        # reported as unanswerable instead of being compared with the wrong hash.
        md2_oid = bytes.fromhex("06092b0e0302050101")
        digest = bytes([0x04, 16]) + bytes(16)
        inner = md2_oid + digest
        self.assertIsNone(FP._find_signed_image_digest(
            bytes([0x30, len(inner)]) + inner))

    def test_asn_times_convert_to_filetime(self):
        import calendar
        expected = (calendar.timegm((2024, 1, 15, 9, 30, 0, 0, 0, 0))
                    + 11644473600) * 10 ** 7
        self.assertEqual(FP._asn_time(0x18, b"20240115093000Z"), expected)
        self.assertEqual(FP._asn_time(0x17, b"240115093000Z"), expected)
        self.assertIsNone(FP._asn_time(0x17, b"not-a-time"))

    def test_pe_reader_separates_unsigned_from_unparseable(self):
        with tempfile.TemporaryDirectory() as tmp:
            der = self._win_certificate(b"\x30\x03\x04\x01\x00")
            directory = 0x200
            good = os.path.join(tmp, "signed.exe")
            with open(good, "wb") as fh:
                fh.write(self._pe_with_cert_table(
                    directory,
                    directory.to_bytes(4, "little") + len(der).to_bytes(4, "little")))
                fh.seek(directory)
                fh.write(der)
            self.assertEqual(FP._pe_embedded_pkcs7(good), der[8:])

            nosig = os.path.join(tmp, "unsigned.exe")
            with open(nosig, "wb") as fh:
                fh.write(self._pe_with_cert_table(directory, b"\x00" * 8))
            self.assertEqual(FP._pe_embedded_pkcs7(nosig), b"")

            junk = os.path.join(tmp, "junk.exe")
            with open(junk, "wb") as fh:
                fh.write(b"this is not a PE file at all, not even close")
            self.assertIsNone(FP._pe_embedded_pkcs7(junk))

            truncated = os.path.join(tmp, "truncated.exe")
            with open(truncated, "wb") as fh:
                fh.write(self._pe_with_cert_table(
                    directory, directory.to_bytes(4, "little") + (9999).to_bytes(4, "little")))
            self.assertIsNone(FP._pe_embedded_pkcs7(truncated))


@unittest.skipUnless(sys.platform == "win32", "crypt32 fallback is Windows-only")
class TestCrypt32FallbackDecision(unittest.TestCase):
    """Deterministic fail-closed mapping onto the four shipped statuses.

    A scripted crypt32 stands in for the DLL so every branch - including the
    ones no file on this host triggers - is exercised, and the clean-up calls
    are asserted rather than assumed.
    """

    class _FakeCrypt32:
        def __init__(self, log, query_ok=True, chain_ok=True, content=b"content"):
            self.log = log
            self.query_ok = query_ok
            self.chain_ok = chain_ok
            self.content = content
            self.chain_handles = iter((0x3333, 0x4444))

        @staticmethod
        def _write(pointer, value):
            ctypes.cast(pointer, ctypes.POINTER(ctypes.c_void_p))[0] = value

        def CryptQueryObject(self, obj_type, name, content_flag, fmt_flag, flags,
                             p_encoding, p_content, p_format, p_store, p_msg, extra):
            self.log.append(("query", content_flag, fmt_flag))
            if not self.query_ok:
                return False
            self._write(p_store, 0x1111)
            self._write(p_msg, 0x2222)
            return True

        def CertEnumCertificatesInStore(self, store, prev):
            return 0x1234

        def CryptMsgGetParam(self, msg, param, index, buf, p_size):
            p_size._obj.value = len(self.content)
            if buf is not None:
                ctypes.memmove(buf, self.content, len(self.content))
            return True

        def CertGetCertificateChain(self, engine, leaf, when, aux, para, flags,
                                    reserved, p_chain):
            self.log.append("chain")
            if not self.chain_ok:
                return False
            self._write(p_chain, next(self.chain_handles))
            return True

        def CertFreeCertificateChain(self, ctx):
            self.log.append(("free-chain", ctx.value))

        def CertFreeCertificateContext(self, cert):
            self.log.append("free-cert")

        def CertCloseStore(self, store, flags):
            self.log.append("close-store")

        def CryptMsgClose(self, msg):
            self.log.append("close-msg")

    def setUp(self):
        self.digest = b"\x01" * 32
        self.log = []

    _MIDPOINT = 160000000000000000   # a FILETIME inside every fixture window

    def _run(self, *, der=b"PKCS7-DER", query_ok=True, chain_ok=True,
             signed=("SHA256", b"\x01" * 32), os_digest=b"\x01" * 32,
             now=(0, 0), then=(0, 0), window=_MIDPOINT, crypt32="dll",
             countersign=None, catalog=(), catalog_trust=None):
        fake = self._FakeCrypt32(self.log, query_ok=query_ok, chain_ok=chain_ok)
        errors = {0x3333: now, 0x4444: then}
        oid_base, oid_auth = FP._POLICY_OID_BASE, FP._POLICY_OID_AUTHENTICODE

        def policy(_dll, ctx, oid, extra=None):
            pair = errors.get(getattr(ctx, "value", None))
            if pair is None:
                return None
            return pair[0] if oid is oid_base else pair[1]

        blob = der
        if countersign is True:
            blob = der + FP._COUNTERSIGNATURE_OID_DER[0]
        patches = [
            mock.patch.object(FP, "_get_crypt32",
                              return_value=None if crypt32 is None else fake),
            mock.patch.object(FP, "_pe_embedded_pkcs7", return_value=blob),
            mock.patch.object(FP, "_select_signer_cert", return_value=0x1234),
            mock.patch.object(FP, "_cert_display_name", return_value="Contoso CA"),
            mock.patch.object(FP, "_find_signed_image_digest", return_value=signed),
            mock.patch.object(FP, "_os_image_digest", return_value=os_digest),
            mock.patch.object(FP, "_chain_policy_error", side_effect=policy),
            mock.patch.object(FP, "_chain_validity_window", return_value=window),
            # A file with no embedded signature is asked about catalogs, so the
            # fixtures answer that question too. The default is the measured
            # "no catalog claims it", which is what kept these tests' old meaning.
            mock.patch.object(FP, "_catalog_membership",
                              return_value=None if catalog is None
                              else list(catalog)),
            mock.patch.object(FP, "_catalog_signature_state",
                              return_value=catalog_trust or (
                                  True, "Microsoft Windows",
                                  "catalog-chain-trusted")),
        ]
        with ExitStack() as stack:
            for patch in patches:
                stack.enter_context(patch)
            status, signer, reason = FP._crypt32_verify_signature(
                r"C:\ProgramData\staged.exe")
        return status, signer, reason, fake

    def test_digest_match_and_trusted_chain_is_signed_valid(self):
        status, signer, reason, fake = self._run()
        self.assertEqual(status, FP.SIG_VALID)
        self.assertEqual(signer, "Contoso CA")
        self.assertIn("chain-trusted", reason)

    def test_every_handle_is_released(self):
        *_, fake = self._run()
        kinds = [e[0] if isinstance(e, tuple) else e for e in fake.log]
        self.assertEqual(kinds.count("free-chain"), 1)
        self.assertEqual(kinds.count("free-cert"), 1)
        self.assertEqual(kinds.count("close-store"), 1)
        self.assertEqual(kinds.count("close-msg"), 1)

    def test_query_uses_the_format_flag_this_host_accepts(self):
        *_, fake = self._run()
        query = next(e for e in fake.log if isinstance(e, tuple) and e[0] == "query")
        self.assertEqual(query[1], FP._CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBEDDED)
        self.assertEqual(query[2], FP._CERT_QUERY_FORMAT_FLAG_ACCEPTED)

    def test_content_mismatch_is_invalid_and_needs_no_chain(self):
        # The chain policies pass for a byte-flipped copy, so this short circuit
        # is the only thing that keeps tampered malware out of signed_valid.
        status, signer, reason, fake = self._run(os_digest=b"\x02" * 32)
        self.assertEqual(status, FP.SIG_INVALID)
        self.assertIn("digest-mismatch", reason)
        self.assertNotIn("chain", fake.log)

    def test_expired_signer_without_timestamp_is_invalid(self):
        status, _, _, _ = self._run(now=(FP._CERT_E_EXPIRED, FP._CERT_E_EXPIRED),
                                    der=b"PKCS7-no-countersignature")
        self.assertEqual(status, FP.SIG_INVALID)

    def test_expired_signer_with_timestamp_is_valid(self):
        status, _, reason, fake = self._run(
            now=(FP._CERT_E_EXPIRED, FP._CERT_E_EXPIRED), then=(0, 0),
            countersign=True)
        self.assertEqual(status, FP.SIG_VALID)
        self.assertIn("timestamped", reason)
        self.assertEqual(fake.log.count("chain"), 2)

    def test_expired_timestamped_signer_with_still_broken_chain_is_invalid(self):
        status, _, _, _ = self._run(
            now=(FP._CERT_E_EXPIRED, FP._CERT_E_EXPIRED),
            then=(FP._CERT_E_EXPIRED, FP._CERT_E_EXPIRED), countersign=True)
        self.assertEqual(status, FP.SIG_INVALID)

    def test_untrusted_root_is_invalid(self):
        status, _, reason, _ = self._run(now=(0x800B0109, 0x800B0109))
        self.assertEqual(status, FP.SIG_INVALID)
        self.assertIn("chain-untrusted", reason)

    def test_unknown_policy_error_is_unavailable_not_valid(self):
        status, _, reason, _ = self._run(now=(0x12345678, 0x12345678))
        self.assertEqual(status, FP.SIG_UNAVAILABLE)
        self.assertIn("chain-policy-unknown", reason)

    def test_no_embedded_blob_and_no_signature_container_is_unsigned(self):
        status, _, _, _ = self._run(der=b"", query_ok=False)
        self.assertEqual(status, FP.SIG_UNSIGNED)

    def test_unreadable_embedded_blob_is_unavailable_not_unsigned(self):
        status, _, _, _ = self._run(der=b"PKCS7", query_ok=False)
        self.assertEqual(status, FP.SIG_UNAVAILABLE)

    def test_unparseable_container_never_reaches_the_signature_store(self):
        status, _, reason, fake = self._run(der=None)
        self.assertEqual(status, FP.SIG_UNAVAILABLE)
        self.assertEqual(reason, "container-unparseable")
        self.assertEqual(fake.log, [])

    def test_missing_signed_digest_is_unavailable(self):
        status, _, reason, _ = self._run(signed=None)
        self.assertEqual(status, FP.SIG_UNAVAILABLE)
        self.assertIn("no-image-digest", reason)

    def test_missing_os_digest_is_unavailable(self):
        status, _, reason, _ = self._run(os_digest=None)
        self.assertEqual(status, FP.SIG_UNAVAILABLE)
        self.assertIn("os-image-digest", reason)

    def test_chain_build_failure_is_unavailable(self):
        status, _, reason, _ = self._run(chain_ok=False)
        self.assertEqual(status, FP.SIG_UNAVAILABLE)
        self.assertEqual(reason, "chain-build-failed")

    def test_policy_call_failure_is_unavailable(self):
        status, _, reason, _ = self._run(now=(None, None))
        self.assertEqual(status, FP.SIG_UNAVAILABLE)
        self.assertEqual(reason, "chain-policy-call-failed")

    def test_crypt32_unavailable_is_unavailable(self):
        status, _, reason, _ = self._run(crypt32=None)
        self.assertEqual(status, FP.SIG_UNAVAILABLE)
        self.assertEqual(reason, "crypt32-unavailable")

    def test_no_validity_window_forces_the_expired_signer_to_invalid(self):
        status, _, _, _ = self._run(
            now=(FP._CERT_E_EXPIRED, FP._CERT_E_EXPIRED), window=None,
            countersign=True)
        self.assertEqual(status, FP.SIG_INVALID)


class TestCrypt32FallbackDispatch(unittest.TestCase):
    """Which verifier answers is decided by the reported host capability."""

    def setUp(self):
        handle, self.path = tempfile.mkstemp(suffix=".exe")
        os.close(handle)
        self.addCleanup(lambda: os.path.exists(self.path) and os.remove(self.path))

    def _classify(self, capability, fallback_result):
        used = []

        def _boom(_path):
            used.append("wintrust")
            raise AssertionError("WinVerifyTrust must not run in chain_fallback mode")

        with mock.patch.dict(FP._SIGNATURE_CACHE, {}, clear=True), \
                mock.patch.object(FP, "sys") as sys_mock, \
                mock.patch.object(FP, "signature_verifier_state",
                                  return_value=capability), \
                mock.patch.object(FP, "_wintrust_verify", side_effect=_boom), \
                mock.patch.object(FP, "_crypt32_verify_signature",
                                  return_value=fallback_result):
            sys_mock.platform = "win32"
            return FP._verify_executable_signature(self.path), used

    def test_chain_fallback_capability_uses_the_fallback_result(self):
        (status, signer), used = self._classify(
            "chain_fallback", (FP.SIG_VALID, "HP Inc.", "digest-match-chain-trusted"))
        self.assertEqual((status, signer), (FP.SIG_VALID, "HP Inc."))
        self.assertEqual(used, [])

    def test_fallback_reason_is_never_reported_as_a_signer(self):
        (status, signer), _ = self._classify(
            "chain_fallback", (FP.SIG_INVALID, "Contoso", "digest-mismatch-SHA256"))
        self.assertEqual((status, signer), (FP.SIG_INVALID, "Contoso"))

    def test_all_four_fallback_statuses_are_passed_through(self):
        for status in FP.SIG_STATUSES:
            with self.subTest(status=status):
                (got, _), _ = self._classify("chain_fallback", (status, "CA", "why"))
                self.assertEqual(got, status)

    def test_unavailable_capability_does_not_call_either_verifier(self):
        with mock.patch.dict(FP._SIGNATURE_CACHE, {}, clear=True), \
                mock.patch.object(FP, "sys") as sys_mock, \
                mock.patch.object(FP, "signature_verifier_state",
                                  return_value="unavailable"), \
                mock.patch.object(FP, "_wintrust_verify") as wvt, \
                mock.patch.object(FP, "_crypt32_verify_signature") as fallback:
            sys_mock.platform = "win32"
            self.assertEqual(FP._verify_executable_signature(self.path),
                             (FP.SIG_UNAVAILABLE, ""))
            wvt.assert_not_called()
            fallback.assert_not_called()

    def test_chain_fallback_still_counts_suspicious_statuses_as_evidence(self):
        scanner = LiveScanner()
        procs = [_FakeProc(pid=8100, name="stage.exe", exe=r"C:\ProgramData\stage.exe")]
        with mock.patch.object(FP, "signature_verifier_state",
                               return_value="chain_fallback"), \
                mock.patch.object(FP, "_crypt32_verify_signature",
                                  return_value=(FP.SIG_UNAVAILABLE, "", "crypt32-unavailable")):
            count = scanner._count_suspicious_path_procs(procs)
        self.assertEqual(count, 1.0)
        row = scanner.get_detection_evidence()["unsigned_module_count"][0]
        self.assertEqual(row["signature_status"], "signature_unavailable")


class TestVerifierCapabilityProbe(unittest.TestCase):
    """chain_fallback is claimed only after the fallback really verified."""

    def _state(self, wintrust_code, fallback_status):
        original = FP._verifier_capability
        FP._verifier_capability = None
        self.addCleanup(setattr, FP, "_verifier_capability", original)
        consulted = []

        def _fallback(_path):
            consulted.append(_path)
            return (fallback_status, "", "reason")

        with mock.patch.object(FP, "sys") as sys_mock, \
                mock.patch.object(FP, "_wintrust_verify",
                                  return_value=wintrust_code), \
                mock.patch.object(FP, "_crypt32_verify_signature", side_effect=_fallback):
            sys_mock.platform = "win32"
            return FP.signature_verifier_state(), consulted

    def test_broken_provider_with_working_fallback_is_chain_fallback(self):
        state, consulted = self._state(0x800B0001, FP.SIG_VALID)
        self.assertEqual(state, "chain_fallback")
        self.assertEqual(len(consulted), 1)

    def test_broken_provider_with_failing_fallback_is_unavailable(self):
        for status in (FP.SIG_INVALID, FP.SIG_UNSIGNED, FP.SIG_UNAVAILABLE):
            with self.subTest(status=status):
                state, _ = self._state(0x800B0001, status)
                self.assertEqual(state, "unavailable")

    def test_working_provider_never_consults_the_fallback(self):
        state, consulted = self._state(0, FP.SIG_VALID)
        self.assertEqual(state, "available")
        self.assertEqual(consulted, [])


@unittest.skipUnless(sys.platform == "win32", "crypt32 fallback is Windows-only")
class TestLiveAuthenticodeFallback(unittest.TestCase):
    """Real binaries on this host, cross-checked against PowerShell's
    Get-AuthenticodeSignature (the independent oracle recorded in
    WINDOWS_FP_FIX_V2_REPORT.md).

    These are live measurements, not mocks: they fail if the fallback stops
    agreeing with the OS.
    """

    SIGNED = [
        ("HP", r"C:\ProgramData\HP\Telemetry\collectors"
               r"\hp-telemetry-application-info-collector_ver_6.471.50920"
               r"\hp-data-retriever.exe", "HP Inc."),
        ("Brave", r"C:\Users\vasur\AppData\Local\BraveSoftware\Brave-Browser"
                  r"\Application\brave.exe", "Brave Software, Inc."),
        ("Edge", r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
         "Microsoft Corporation"),
        ("kernel32", r"C:\Windows\System32\kernel32.dll", "Microsoft Windows"),
        ("git", r"C:\Program Files\Git\bin\git.exe", None),
    ]
    UNSIGNED = [
        ("mongod", r"C:\Program Files\MongoDB\Server\8.3\bin\mongod.exe"),
    ]

    def _fresh(self, path):
        FP._SIGNATURE_CACHE.pop(path.lower(), None)
        return FP._crypt32_verify_signature(path)

    def test_real_signed_vendor_binaries_verify_as_valid(self):
        checked = []
        for label, path, signer_part in self.SIGNED:
            if not os.path.isfile(path):
                continue
            checked.append(label)
            status, signer, reason = self._fresh(path)
            self.assertEqual(status, FP.SIG_VALID, f"{label}: {signer}/{reason}")
            self.assertTrue(signer, f"{label} lost its signer name")
            if signer_part:
                self.assertIn(signer_part, signer)
        self.assertGreaterEqual(len(checked), 3,
                                "too few reference binaries present to prove the path")

    def test_genuinely_unsigned_binary_is_unsigned_not_unavailable(self):
        for label, path in self.UNSIGNED:
            if not os.path.isfile(path):
                continue
            status, signer, reason = self._fresh(path)
            self.assertEqual(status, FP.SIG_UNSIGNED, label)
            self.assertEqual(signer, "")

    def test_tampered_copy_is_invalid_even_though_its_chain_still_verifies(self):
        donor = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
        if not os.path.isfile(donor):
            self.skipTest("no signed donor binary on this host")
        with open(donor, "rb") as fh:
            data = bytearray(fh.read())
        for offset in (0x2000, 0x2001, 0x2002, 0x2003):
            data[offset] ^= 0xFF
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "tampered.exe")
            with open(path, "wb") as fh:
                fh.write(data)
            status, signer, reason = FP._crypt32_verify_signature(path)
        self.assertEqual(status, FP.SIG_INVALID)
        self.assertIn("digest-mismatch", reason)
        self.assertTrue(signer, "a flipped copy keeps the original signer name")

    def test_staged_vendor_binary_is_no_longer_counted_as_evidence(self):
        # End to end through the extractor, with the real verifier: the HP
        # collector is not whitelisted by path, so only its signature can
        # release it.
        path = self.SIGNED[0][1]
        if not os.path.isfile(path):
            self.skipTest("HP reference binary not present")
        FP._SIGNATURE_CACHE.clear()
        scanner = LiveScanner()
        with mock.patch.object(FP, "signature_verifier_state",
                               return_value="chain_fallback"):
            count = scanner._count_suspicious_path_procs(
                [_FakeProc(pid=8200, name=Path(path).name, exe=path)])
        self.assertEqual(count, 0.0)
        self.assertEqual(scanner.get_detection_evidence(), {})

    def test_unsigned_staged_binary_is_still_counted_by_the_real_verifier(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "staged.exe")
            with open(path, "wb") as fh:
                # A real PE layout with an empty certificate directory: the
                # verifier has to say "unsigned", not the fail-closed
                # "unavailable" it returns for bytes it cannot parse.
                fh.write(TestSignedPeFixture._pe_with_cert_table(
                    self, 0x200, b"\x00" * 8))
            status, signer, reason = FP._crypt32_verify_signature(path)
            self.assertEqual(status, FP.SIG_UNSIGNED, reason)
            self.assertEqual(signer, "")
            FP._SIGNATURE_CACHE.clear()
            scanner = LiveScanner()
            with mock.patch.object(FP, "signature_verifier_state",
                                   return_value="chain_fallback"):
                count = scanner._count_suspicious_path_procs(
                    [_FakeProc(pid=8201, name="staged.exe", exe=path)])
        self.assertEqual(count, 1.0)

    def test_host_capability_probe_matches_this_hosts_measured_state(self):
        # Recorded live: WinVerifyTrust answers TRUST_E_PROVIDER_UNKNOWN here,
        # so the fallback has to be what makes classification possible.
        state = FP.signature_verifier_state()
        self.assertIn(state, ("available", "chain_fallback"))

    def test_signature_unavailable_is_kept_separate_from_unsigned(self):
        status, _signer, reason = FP._crypt32_verify_signature(
            os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                         "System32", "drivers", "inexistent-fp.sys"))
        self.assertNotIn(status, (FP.SIG_VALID,))
        self.assertTrue(reason)


class TestCatalogSignedClassification(unittest.TestCase):
    """Catalog-signed is a proven status, not a whitelist.

    A Windows file usually carries no embedded PKCS#7 at all; its signature
    lives in a ``.cat`` that certifies its digest. These fixtures keep the four
    answers distinct - proven member, proven non-member, untrusted member and
    no answer - because collapsing any of them either clears a staged binary
    that is not signed or keeps calling a signed one unsigned.
    """

    CATALOG = r"C:\Windows\System32\CatRoot\{F7508E57}\Package\Demo.cat"

    def setUp(self):
        self._saved_trust = dict(FP._CATALOG_TRUST_CACHE)
        FP._CATALOG_TRUST_CACHE.clear()
        self._saved_sig = dict(FP._SIGNATURE_CACHE)
        FP._SIGNATURE_CACHE.clear()

    def tearDown(self):
        FP._CATALOG_TRUST_CACHE.clear()
        FP._CATALOG_TRUST_CACHE.update(self._saved_trust)
        FP._SIGNATURE_CACHE.clear()
        FP._SIGNATURE_CACHE.update(self._saved_sig)

    def _verdict(self, membership, trust):
        with mock.patch.object(FP, "_catalog_membership",
                               return_value=membership) as member, \
                mock.patch.object(FP, "_catalog_signature_state",
                                  return_value=trust) as state:
            status, signer, reason = FP._catalog_verify_signature(
                r"C:\Users\v\AppData\Local\Temp\staged.exe")
        return status, signer, reason, member, state

    def test_member_with_trusted_catalog_is_catalog_signed(self):
        status, signer, reason, _m, _s = self._verdict(
            [self.CATALOG], (True, "Microsoft Windows", "catalog-chain-trusted"))
        self.assertEqual(status, FP.SIG_CATALOG_SIGNED)
        self.assertEqual(signer, "Microsoft Windows")
        self.assertIn("digest-in-catalog-chain-trusted", reason)

    def test_catalog_signed_is_not_a_suspicious_status_but_the_others_are(self):
        self.assertIn(FP.SIG_CATALOG_SIGNED, FP.SIG_STATUSES)
        self.assertNotIn(FP.SIG_CATALOG_SIGNED, FP.SIG_SUSPICIOUS_STATUSES)
        # The fail-closed half of the vocabulary is unchanged, so nothing that
        # used to count as evidence stops counting.
        self.assertEqual(FP.SIG_SUSPICIOUS_STATUSES,
                         (FP.SIG_UNSIGNED, FP.SIG_INVALID, FP.SIG_UNAVAILABLE))

    def test_proven_non_member_stays_unsigned(self):
        status, signer, reason, _m, _s = self._verdict([], None)
        self.assertEqual(status, FP.SIG_UNSIGNED)
        self.assertEqual(signer, "")
        self.assertEqual(reason, "no-embedded-or-catalog-signature")

    def test_membership_that_cannot_answer_is_unavailable_not_unsigned(self):
        # "no catalog claims it" is evidence; "the OS would not say" is not,
        # and the two must not be reported with the same word.
        status, _s, reason, _m, state = self._verdict(None, None)
        self.assertEqual(status, FP.SIG_UNAVAILABLE)
        self.assertEqual(reason, "catalog-membership-unavailable")
        state.assert_not_called()

    def test_untrusted_catalog_chain_is_invalid(self):
        status, signer, _reason, _m, _s = self._verdict(
            [self.CATALOG],
            (False, "Contoso", "catalog-chain-untrusted-0x800B0109"))
        self.assertEqual(status, FP.SIG_INVALID)
        self.assertEqual(signer, "Contoso")

    def test_catalog_chain_that_cannot_answer_is_unavailable(self):
        status, _s, reason, _m, _st = self._verdict(
            [self.CATALOG], (None, "Microsoft Windows", "catalog-not-parseable"))
        self.assertEqual(status, FP.SIG_UNAVAILABLE)
        self.assertIn("catalog-not-parseable", reason)

    def test_catalog_verdict_is_cached_across_files(self):
        # Building the chain costs tens of milliseconds, and one catalog
        # certifies thousands of files.
        with mock.patch.object(FP, "_catalog_membership",
                               return_value=[self.CATALOG]), \
                mock.patch.object(FP, "_catalog_signature_state",
                                  return_value=(True, "Microsoft Windows",
                                                "catalog-chain-trusted")) as state:
            for name in ("a.exe", "b.exe", "c.exe"):
                status, _signer, _reason = FP._catalog_verify_signature(
                    r"C:\Windows\System32" + "\\" + name)
                self.assertEqual(status, FP.SIG_CATALOG_SIGNED)
        self.assertEqual(state.call_count, 1)

    def test_full_trust_cache_fails_closed(self):
        FP._CATALOG_TRUST_CACHE.update(
            {f"filler-{i}.cat": (True, "X", "cached")
             for i in range(FP._CATALOG_TRUST_CACHE_MAX)})
        with mock.patch.object(FP, "_catalog_membership",
                               return_value=[self.CATALOG]), \
                mock.patch.object(FP, "_catalog_signature_state") as state:
            status, _signer, reason = FP._catalog_verify_signature(
                r"C:\Users\v\AppData\Local\Temp\staged.exe")
        state.assert_not_called()
        self.assertEqual(status, FP.SIG_UNAVAILABLE)
        self.assertEqual(reason, "catalog-trust-cache-full")

    def test_membership_asks_once_and_never_scans_the_catalog_database(self):
        # A second enumeration call, or the terminating NULL, makes wintrust
        # search every catalog on the volume: measured at over 20 s per file.
        class _FakeWintrust:
            CATALOG_PATH = r"C:\Windows\System32\CatRoot\Package\Demo.cat"

            def __init__(self, context, info_ok):
                self.context = context
                self.info_ok = info_ok
                self.enum_calls = 0

            def CryptCATAdminAcquireContext2(self, admin, *args):
                admin._obj.value = 0x1111
                return True

            def CryptCATAdminCalcHashFromFileHandle2(self, admin, handle,
                                                     p_size, buf, flags):
                if buf is None:
                    p_size._obj.value = 32
                    return True
                ctypes.memset(buf, 0xAB, 32)
                return True

            def CryptCATAdminEnumCatalogFromHash(self, admin, digest, size,
                                                 reserved, p_cursor):
                self.enum_calls += 1
                return self.context

            def CryptCATCatalogInfoFromContext(self, ctx, buf, flags):
                if not self.info_ok:
                    return False
                payload = (struct.pack("<I", FP._CATINFO_BUFFER_SIZE)
                           + self.CATALOG_PATH.encode("utf-16-le") + b"\x00\x00")
                ctypes.memset(buf, 0, FP._CATINFO_BUFFER_SIZE)
                ctypes.memmove(buf, payload, len(payload))
                return True

            def CryptCATAdminReleaseContext(self, admin, flags):
                return True

        def run(context, info_ok=True):
            wintrust = _FakeWintrust(context, info_ok)
            kernel32 = mock.MagicMock()
            kernel32.CreateFileW.return_value = 0x3333
            with mock.patch.object(FP, "_get_catadmin", return_value=wintrust), \
                    mock.patch.object(FP, "_get_file_kernel32",
                                      return_value=kernel32):
                return FP._catalog_membership(
                    r"C:\Windows\System32\cmd.exe"), wintrust.enum_calls

        self.assertEqual(run(0), ([], 1))
        self.assertEqual(run(0x2222), ([_FakeWintrust.CATALOG_PATH], 1))
        # A context whose path cannot be read proves nothing, and must not be
        # reported as "no catalog claims this file".
        self.assertEqual(run(0x2222, info_ok=False), (None, 1))

    def test_membership_is_answered_by_the_api_not_by_a_path_list(self):
        with mock.patch.object(FP, "_get_catadmin", return_value=None):
            self.assertIsNone(FP._catalog_membership(
                r"C:\Windows\System32\cmd.exe"))

    def test_catalog_path_is_read_from_the_inline_utf16_the_api_returns(self):
        # The documented CATINFO layout puts pointers where this build puts the
        # path text, so the decode is done on raw bytes from offset +4.
        class _FakeCatadmin:
            def __init__(self, text, ok=True):
                self.text, self.ok = text, ok

            def CryptCATCatalogInfoFromContext(self, ctx, buf, flags):
                if not self.ok:
                    return False
                payload = (struct.pack("<I", FP._CATINFO_BUFFER_SIZE)
                           + self.text.encode("utf-16-le") + b"\x00\x00")
                ctypes.memset(buf, 0, FP._CATINFO_BUFFER_SIZE)
                ctypes.memmove(buf, payload, len(payload))
                return True

        path = r"C:\Windows\System32\CatRoot\Package\Demo.cat"
        self.assertEqual(FP._catalog_path_from_context(
            _FakeCatadmin(path), 0x1), path)
        self.assertEqual(
            FP._catalog_path_from_context(_FakeCatadmin("unused", ok=False), 0x1),
            "")

    def test_embedded_path_asks_the_catalog_only_when_no_signature_exists(self):
        # der=b"" and a failing query is "this PE has no signature at all"; the
        # catalog question is what decides unsigned versus catalog-signed.
        helper = TestCrypt32FallbackDecision()
        helper.setUp()
        status, signer, _reason, _fake = helper._run(
            der=b"", query_ok=False, catalog=[self.CATALOG])
        self.assertEqual(status, FP.SIG_CATALOG_SIGNED)
        self.assertEqual(signer, "Microsoft Windows")

    def test_catalog_question_never_runs_for_an_embedded_signature(self):
        helper = TestCrypt32FallbackDecision()
        helper.setUp()
        with mock.patch.object(FP, "_catalog_verify_signature") as catalog:
            status, _signer, _reason, _fake = helper._run()
        self.assertEqual(status, FP.SIG_VALID)
        catalog.assert_not_called()

    def test_gate_stops_counting_a_catalog_signed_staged_process(self):
        scanner = LiveScanner()
        with tempfile.TemporaryDirectory() as tmp:
            staged = os.path.join(tmp, "vendor-tool.exe")
            open(staged, "wb").write(b"MZ")
            with mock.patch.object(FP, "signature_verifier_state",
                                   return_value="chain_fallback"), \
                    mock.patch.object(FP, "_pe_embedded_pkcs7", return_value=b""), \
                    mock.patch.object(FP, "_catalog_membership",
                                      return_value=[self.CATALOG]), \
                    mock.patch.object(FP, "_catalog_signature_state",
                                      return_value=(True, "Microsoft Windows",
                                                    "catalog-chain-trusted")):
                count = scanner._count_suspicious_path_procs(
                    [_FakeProc(pid=8300, name="vendor-tool.exe", exe=staged)])
            self.assertEqual(count, 0.0)
            self.assertEqual(scanner.get_detection_evidence(), {})

    def test_gate_still_counts_a_process_no_catalog_claims(self):
        scanner = LiveScanner()
        with tempfile.TemporaryDirectory() as tmp:
            staged = os.path.join(tmp, "dropper.exe")
            open(staged, "wb").write(b"MZ")
            with mock.patch.object(FP, "signature_verifier_state",
                                   return_value="chain_fallback"), \
                    mock.patch.object(FP, "_pe_embedded_pkcs7", return_value=b""), \
                    mock.patch.object(FP, "_catalog_membership", return_value=[]):
                count = scanner._count_suspicious_path_procs(
                    [_FakeProc(pid=8301, name="dropper.exe", exe=staged)])
            self.assertEqual(count, 1.0)
            evidence = scanner.get_detection_evidence()
            self.assertIn("unsigned_module_count", evidence)
            self.assertEqual(
                evidence["unsigned_module_count"][0]["signature_status"],
                FP.SIG_UNSIGNED)

    def test_gate_counts_a_staged_process_the_catalog_could_not_answer_for(self):
        # Fail-closed: wintrust refusing to hash the file is not a clean bill of
        # health.
        scanner = LiveScanner()
        with tempfile.TemporaryDirectory() as tmp:
            staged = os.path.join(tmp, "half-written.exe")
            open(staged, "wb").write(b"MZ")
            with mock.patch.object(FP, "signature_verifier_state",
                                   return_value="chain_fallback"), \
                    mock.patch.object(FP, "_pe_embedded_pkcs7", return_value=b""), \
                    mock.patch.object(FP, "_catalog_membership", return_value=None):
                count = scanner._count_suspicious_path_procs(
                    [_FakeProc(pid=8302, name="half-written.exe", exe=staged)])
        self.assertEqual(count, 1.0)

    def test_catalog_failure_never_downgrades_the_container_verdict(self):
        # The PE container proved there is no embedded signature; a catalog
        # question that cannot be answered must not turn that into
        # "unverifiable" and must not hide what was proved.
        with mock.patch.object(FP, "_pe_embedded_pkcs7", return_value=b""), \
                mock.patch.object(FP, "_catalog_verify_signature",
                                  return_value=(FP.SIG_UNAVAILABLE, "",
                                                "catalog-membership-unavailable")):
            status, signer, reason = FP._crypt32_verify_signature(
                r"C:\Users\v\AppData\Local\Temp\staged.exe")
        self.assertEqual(status, FP.SIG_UNSIGNED)
        self.assertIn("no-embedded-signature", reason)
        self.assertIn("catalog-membership-unavailable", reason)

    def test_untrusted_catalog_chain_is_not_silently_called_unsigned(self):
        with mock.patch.object(FP, "_pe_embedded_pkcs7", return_value=b""), \
                mock.patch.object(FP, "_catalog_verify_signature",
                                  return_value=(FP.SIG_INVALID, "Contoso",
                                                "catalog-chain-untrusted")):
            status, signer, reason = FP._crypt32_verify_signature(
                r"C:\Users\v\AppData\Local\Temp\staged.exe")
        self.assertEqual(status, FP.SIG_INVALID)
        self.assertEqual(signer, "Contoso")
        self.assertNotIn("no-embedded-signature", reason)


    def test_expired_catalog_chain_is_trusted_only_with_a_timestamp(self):
        # Measured on this host: Runlevel-Win2-Minimal-merged-Package.cat fails
        # with CERT_E_EXPIRED, so a file covered only by it would otherwise be
        # reported signature_invalid. The countersignature is what allows the
        # chain to be judged inside its own validity window.
        helper = TestCrypt32FallbackDecision()
        helper.setUp()
        fake = helper._FakeCrypt32(helper.log, query_ok=True, chain_ok=True)
        exp = FP._CERT_E_EXPIRED
        errors = {0x3333: (exp, exp), 0x4444: (0, 0)}
        oid_base, oid_auth = FP._POLICY_OID_BASE, FP._POLICY_OID_AUTHENTICODE

        def policy(_dll, ctx, oid, extra=None):
            pair = errors.get(getattr(ctx, "value", None))
            if pair is None:
                return None
            return pair[0] if oid is oid_base else pair[1]

        with tempfile.TemporaryDirectory() as tmp:
            cat = os.path.join(tmp, "Demo.cat")
            with open(cat, "wb") as fh:
                fh.write(b"PKCS7" + FP._COUNTERSIGNATURE_OID_DER[0])
            with mock.patch.object(FP, "_get_crypt32", return_value=fake), \
                    mock.patch.object(FP, "_select_signer_cert",
                                      return_value=0x1234), \
                    mock.patch.object(FP, "_cert_display_name",
                                      return_value="Microsoft Windows"), \
                    mock.patch.object(FP, "_chain_policy_error",
                                      side_effect=policy), \
                    mock.patch.object(FP, "_chain_validity_window",
                                      return_value=TestCrypt32FallbackDecision._MIDPOINT):
                trusted, signer, reason = FP._catalog_signature_state(cat)
        self.assertIs(trusted, True)
        self.assertEqual(signer, "Microsoft Windows")
        self.assertIn("timestamped-window", reason)

    def test_expired_catalog_chain_without_a_timestamp_stays_untrusted(self):
        helper = TestCrypt32FallbackDecision()
        helper.setUp()
        fake = helper._FakeCrypt32(helper.log, query_ok=True, chain_ok=True)
        exp = FP._CERT_E_EXPIRED

        def policy(_dll, ctx, oid, extra=None):
            return exp

        with tempfile.TemporaryDirectory() as tmp:
            cat = os.path.join(tmp, "Demo.cat")
            with open(cat, "wb") as fh:
                fh.write(b"PKCS7-no-countersignature")
            with mock.patch.object(FP, "_get_crypt32", return_value=fake), \
                    mock.patch.object(FP, "_select_signer_cert",
                                      return_value=0x1234), \
                    mock.patch.object(FP, "_cert_display_name",
                                      return_value="Microsoft Windows"), \
                    mock.patch.object(FP, "_chain_policy_error",
                                      side_effect=policy):
                trusted, _signer, reason = FP._catalog_signature_state(cat)
        self.assertIs(trusted, False)
        self.assertIn("0x800B0101", reason)

    def test_oversized_catalog_is_skipped_not_read(self):
        with mock.patch("os.path.getsize",
                        return_value=FP._MAX_CATALOG_FILE_BYTES + 1), \
                mock.patch.object(FP, "open") as opener:
            trusted, _signer, reason = FP._catalog_signature_state(
                r"C:\Windows\System32\CatRoot\Big.cat")
        self.assertIsNone(trusted)
        self.assertEqual(reason, "catalog-too-large")
        opener.assert_not_called()

    def test_unreadable_catalog_is_no_answer(self):
        # A catalog that cannot be statted or read is "no answer", which keeps
        # the file suspicious; it must never be reported as unsigned, because
        # that would claim the catalog question was asked.
        with mock.patch("os.path.getsize", side_effect=OSError(13, "denied")):
            trusted, _signer, reason = FP._catalog_signature_state(
                r"C:\Windows\System32\CatRoot\Locked.cat")
        self.assertIsNone(trusted)
        self.assertTrue(reason.startswith("catalog-unreadable-"), reason)


class TestSignerCertificateSelection(unittest.TestCase):
    """The chain must start at the certificate that actually signed the file.

    ``CertEnumCertificatesInStore`` order is undefined, and measured on this host
    the first entry is an intermediate CA for msedge, kernel32 and python. These
    fixtures put the intermediate first so a regression to "whatever comes first"
    fails loudly, and they never hand a fake address to the real DER reader.
    """

    @staticmethod
    def _tlv(tag, value):
        if len(value) < 128:
            return bytes([tag, len(value)]) + value
        n = (len(value).bit_length() + 7) // 8
        return bytes([tag, 0x80 | n]) + len(value).to_bytes(n, "big") + value

    def _name_value(self, common_name):
        """The DER *value* of an issuer Name - what the product compares.

        The product pairs the signerInfo's issuer with the certificate's, using
        the encoded value inside the outer SEQUENCE, not the whole TLV.
        """
        attr = self._tlv(0x30, self._tlv(0x06, bytes.fromhex("550403"))
                         + self._tlv(0x13, common_name))
        return self._tlv(0x31, attr)

    def _name(self, common_name):
        return self._tlv(0x30, self._name_value(common_name))

    def _cert(self, issuer, serial, ca=False, code_signing=False, timestamping=False):
        """A DER certificate shaped like tbsCertificate with real extensions."""
        oids = b""
        if code_signing:
            oids += self._tlv(0x06, bytes.fromhex("2b06010505070303"))
        if timestamping:
            oids += self._tlv(0x06, bytes.fromhex("2b06010505070308"))
        extensions = b""
        if oids:
            extensions += self._tlv(0x30, self._tlv(0x06, bytes.fromhex("551d25"))
                                    + self._tlv(0x04, self._tlv(0x30, oids)))
        if ca:
            extensions += self._tlv(0x30, self._tlv(0x06, bytes.fromhex("551d13"))
                                    + self._tlv(0x04,
                                               self._tlv(0x30, b"\x01\x01\xff")))
        alg = self._tlv(0x30, self._tlv(0x06, bytes.fromhex("2a8648ce3d040302")))
        validity = self._tlv(0x30, self._tlv(0x17, b"240101000000Z")
                             + self._tlv(0x17, b"260101000000Z"))
        tbs = self._tlv(0x30, self._tlv(0xA0, self._tlv(0x02, b"\x02"))
                        + self._tlv(0x02, serial) + alg + self._name(issuer)
                        + validity + self._name(b"subject")
                        + self._tlv(0x30, b"")
                        + (self._tlv(0xA3, self._tlv(0x30, extensions))
                           if extensions else b""))
        return self._tlv(0x30, tbs + alg + self._tlv(0x03, b"\x00signed"))

    def _pkcs7(self, issuer=None, serial=None, corrupt=False):
        if corrupt:
            return b"\x30\x03\x04\x01\x00"
        signer_info = self._tlv(
            0x30, self._tlv(0x02, b"\x01")
            + self._tlv(0x30, self._name(issuer) + self._tlv(0x02, serial))
            + self._tlv(0x30, self._tlv(0x06, bytes.fromhex("2a8648ce3d040302")))
            + self._tlv(0x04, b"encrypted-digest"))
        signed_data = self._tlv(
            0x30, self._tlv(0x02, b"\x01")
            + self._tlv(0x31, self._tlv(0x30, self._tlv(
                0x06, bytes.fromhex("2a8648ce3d030201"))))
            + self._tlv(0x30, self._tlv(
                0x06, bytes.fromhex("2a864886f70d010701")) + self._tlv(0xA0, b""))
            + self._tlv(0xA0, self._cert(b"any-ca", b"\x01", ca=True))
            + self._tlv(0x31, signer_info))
        return self._tlv(
            0x30, self._tlv(0x06, bytes.fromhex("2a864886f70d010702"))
            + self._tlv(0xA0, signed_data))

    class _Store:
        """CertEnumCertificatesInStore semantics over a fixed handle list."""

        def __init__(self, handles):
            self.handles = handles

        def CertEnumCertificatesInStore(self, store, prev):
            position = 0 if prev is None else self.handles.index(prev) + 1
            return self.handles[position] if position < len(self.handles) else None

    def _select(self, handles, ders, pkcs7):
        by_handle = dict(zip(handles, ders))

        def cert_der(handle):
            return by_handle.get(handle)

        with mock.patch.object(FP, "_cert_der", side_effect=cert_der):
            return FP._select_signer_cert(self._Store(handles), None, pkcs7)

    _LEAF_DER = None

    def test_leaf_named_in_the_blob_wins_though_it_is_listed_second(self):
        issuer, serial = b"ms-corp", b"\x11\x22"
        intermediate = self._cert(b" pca ", b"\x99", ca=True, code_signing=True)
        leaf = self._cert(issuer, serial, code_signing=True)
        chosen = self._select([0xAAAA, 0xBBBB], [intermediate, leaf],
                              self._pkcs7(issuer, serial))
        self.assertEqual(chosen, 0xBBBB)

    def test_signer_ids_are_read_from_the_pkcs7(self):
        ids = FP._pkcs7_signer_ids(self._pkcs7(b"ms-corp", b"\x11\x22"))
        self.assertEqual(ids, [(self._name_value(b"ms-corp"), b"\x11\x22")])

    def test_unreadable_pkcs7_falls_back_to_the_code_signing_leaf(self):
        intermediate = self._cert(b"ca", b"\x99", ca=True, code_signing=True)
        leaf = self._cert(b"vendor", b"\x11", code_signing=True)
        chosen = self._select([0xAAAA, 0xBBBB], [intermediate, leaf],
                              self._pkcs7(corrupt=True))
        self.assertEqual(chosen, 0xBBBB)

    def test_timestamping_leaf_is_never_mistaken_for_the_signer(self):
        intermediate = self._cert(b"ca", b"\x99", ca=True)
        code_leaf = self._cert(b"vendor", b"\x11", code_signing=True)
        tsa_leaf = self._cert(b"tsa", b"\x22", timestamping=True)
        chosen = self._select([0xAAAA, 0xBBBB, 0xCCCC],
                              [intermediate, code_leaf, tsa_leaf],
                              self._pkcs7(corrupt=True))
        self.assertEqual(chosen, 0xBBBB)

    def test_two_candidates_is_no_answer(self):
        first = self._cert(b"vendor", b"\x11", code_signing=True)
        second = self._cert(b"vendor", b"\x22", code_signing=True)
        self.assertIsNone(self._select([0xAAAA, 0xBBBB], [first, second],
                                       self._pkcs7(corrupt=True)))

    def test_no_end_entity_certificate_is_no_answer(self):
        ca_one = self._cert(b"ca", b"\x11", ca=True, code_signing=True)
        ca_two = self._cert(b"ca", b"\x22", ca=True, code_signing=True)
        self.assertIsNone(self._select([0xAAAA, 0xBBBB], [ca_one, ca_two],
                                       self._pkcs7(corrupt=True)))

    def test_cert_der_is_not_required_to_hold_a_live_pointer(self):
        # The selector tolerates a certificate whose encoding cannot be read:
        # it is skipped, not treated as the signer.
        leaf = self._cert(b"ms-corp", b"\x11\x22", code_signing=True)
        self.assertIsNone(self._select([0xAAAA, 0xBBBB], [None, leaf],
                                       self._pkcs7(b"nobody", b"\x01")))

    def test_extension_parsing_reads_ca_and_eku(self):
        ca = self._cert(b"ca", b"\x01", ca=True, code_signing=True)
        leaf = self._cert(b"leaf", b"\x02", code_signing=True)
        tsa = self._cert(b"tsa", b"\x03", timestamping=True)
        self.assertTrue(FP._cert_is_ca(ca))
        self.assertFalse(FP._cert_is_ca(leaf))
        self.assertTrue(FP._cert_code_signs(ca))
        self.assertTrue(FP._cert_code_signs(leaf))
        self.assertFalse(FP._cert_code_signs(tsa))
        self.assertEqual(FP._cert_issuer_and_serial(leaf),
                         (self._name_value(b"leaf"), b"\x02"))

    def test_selection_failure_is_reported_as_unavailable(self):
        # A blob whose certificates cannot be identified must not be validated.
        issuer, serial = b"ms-corp", b"\x11\x22"
        der = self._pkcs7(issuer, serial)
        unrelated = self._cert(b"other", b"\x77", code_signing=True)
        fake = TestCrypt32FallbackDecision._FakeCrypt32([], query_ok=True)

        def enum(store, prev):
            return None if prev is not None else 0xAAAA

        fake.CertEnumCertificatesInStore = enum
        with ExitStack() as stack:
            stack.enter_context(mock.patch.object(FP, "_get_crypt32",
                                                  return_value=fake))
            stack.enter_context(mock.patch.object(FP, "_pe_embedded_pkcs7",
                                                  return_value=der))
            stack.enter_context(mock.patch.object(FP, "_cert_der",
                                                  return_value=unrelated))
            status, signer, reason = FP._crypt32_verify_signature(
                r"C:\ProgramData\staged.exe")
        self.assertEqual(status, FP.SIG_UNAVAILABLE)
        self.assertEqual(reason, "signer-certificate-not-identified")


if __name__ == "__main__":
    unittest.main()
