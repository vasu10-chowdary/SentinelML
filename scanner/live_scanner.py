import sys
"""
SentinelML V2 - Live Scanner
Extracts 19 behavioral features from the running system using psutil.

CRITICAL: Feature ordering MUST match training data / scaler feature names.

Features (19 total, in exact order):
 [0]  total_processes
 [1]  suspicious_process_count
 [2]  avg_entropy
 [3]  max_entropy
 [4]  high_entropy_region_count
 [5]  malfind_injection_count
 [6]  crypto_dll_count
 [7]  cmd_vssadmin_count
 [8]  network_connection_count
 [9]  unique_external_ips
[10]  file_handle_count
[11]  registry_handle_count
[12]  orphan_process_count
[13]  powershell_process_count
[14]  unsigned_module_count
[15]  suspicious_mutex_count
[16]  abnormal_privilege_count
[17]  suspicious_thread_count
[18]  defender_tampering_count
"""
import calendar, ipaddress, logging, math, os, time
from pathlib import Path
from typing import Dict, List, Optional, Tuple
import numpy as np
import psutil
from utils.logging_config import get_scanner_logger

log = get_scanner_logger()

FEATURE_NAMES = [
    "total_processes","suspicious_process_count","avg_entropy","max_entropy",
    "high_entropy_region_count","malfind_injection_count","crypto_dll_count",
    "cmd_vssadmin_count","network_connection_count","unique_external_ips",
    "file_handle_count","registry_handle_count","orphan_process_count",
    "powershell_process_count","unsigned_module_count","suspicious_mutex_count",
    "abnormal_privilege_count","suspicious_thread_count","defender_tampering_count",
]


def get_platform_feature_availability() -> dict:
    """
    Return the feature availability status map for the current platform.
    Categories:
    - GENUINE_MEASURED: Directly queried from OS telemetry (psutil, Toolhelp32, filesystem)
    - HEURISTIC_PROXY: Approximate proxy heuristic derived from unprivileged telemetry
    - SUBSTITUTED: Platform-specific equivalent used (e.g. .so on Linux, .dylib on macOS)
    - UNAVAILABLE_PLATFORM: Feature relies on OS subsystem unavailable on this platform (evaluates to 0.0)
    - RESTRICTED_PERMISSION: Requires elevated root/admin permissions
    """
    if sys.platform == "win32":
        return {
            "total_processes": "GENUINE_MEASURED",
            "suspicious_process_count": "GENUINE_MEASURED",
            "avg_entropy": "GENUINE_MEASURED",
            "max_entropy": "GENUINE_MEASURED",
            "high_entropy_region_count": "GENUINE_MEASURED",
            "malfind_injection_count": "HEURISTIC_PROXY",
            "crypto_dll_count": "GENUINE_MEASURED",
            "cmd_vssadmin_count": "GENUINE_MEASURED",
            "network_connection_count": "GENUINE_MEASURED",
            "unique_external_ips": "GENUINE_MEASURED",
            "file_handle_count": "GENUINE_MEASURED",
            "registry_handle_count": "HEURISTIC_PROXY",
            "orphan_process_count": "GENUINE_MEASURED",
            "powershell_process_count": "GENUINE_MEASURED",
            "unsigned_module_count": "HEURISTIC_PROXY",
            "suspicious_mutex_count": "HEURISTIC_PROXY",
            "abnormal_privilege_count": "HEURISTIC_PROXY",
            "suspicious_thread_count": "HEURISTIC_PROXY",
            "defender_tampering_count": "GENUINE_MEASURED",
        }
    elif sys.platform.startswith("linux"):
        return {
            "total_processes": "GENUINE_MEASURED",
            "suspicious_process_count": "GENUINE_MEASURED",
            "avg_entropy": "GENUINE_MEASURED",
            "max_entropy": "GENUINE_MEASURED",
            "high_entropy_region_count": "GENUINE_MEASURED",
            "malfind_injection_count": "HEURISTIC_PROXY",
            "crypto_dll_count": "SUBSTITUTED",
            "cmd_vssadmin_count": "SUBSTITUTED",
            "network_connection_count": "GENUINE_MEASURED",
            "unique_external_ips": "GENUINE_MEASURED",
            "file_handle_count": "UNAVAILABLE_PLATFORM",
            "registry_handle_count": "UNAVAILABLE_PLATFORM",
            "orphan_process_count": "GENUINE_MEASURED",
            "powershell_process_count": "GENUINE_MEASURED",
            "unsigned_module_count": "HEURISTIC_PROXY",
            "suspicious_mutex_count": "HEURISTIC_PROXY",
            "abnormal_privilege_count": "UNAVAILABLE_PLATFORM",
            "suspicious_thread_count": "HEURISTIC_PROXY",
            "defender_tampering_count": "UNAVAILABLE_PLATFORM",
        }
    else:  # darwin / macos
        return {
            "total_processes": "GENUINE_MEASURED",
            "suspicious_process_count": "GENUINE_MEASURED",
            "avg_entropy": "GENUINE_MEASURED",
            "max_entropy": "GENUINE_MEASURED",
            "high_entropy_region_count": "GENUINE_MEASURED",
            "malfind_injection_count": "HEURISTIC_PROXY",
            "crypto_dll_count": "SUBSTITUTED",
            "cmd_vssadmin_count": "SUBSTITUTED",
            "network_connection_count": "RESTRICTED_PERMISSION",
            "unique_external_ips": "RESTRICTED_PERMISSION",
            "file_handle_count": "UNAVAILABLE_PLATFORM",
            "registry_handle_count": "UNAVAILABLE_PLATFORM",
            "orphan_process_count": "GENUINE_MEASURED",
            "powershell_process_count": "GENUINE_MEASURED",
            "unsigned_module_count": "HEURISTIC_PROXY",
            "suspicious_mutex_count": "HEURISTIC_PROXY",
            "abnormal_privilege_count": "UNAVAILABLE_PLATFORM",
            "suspicious_thread_count": "HEURISTIC_PROXY",
            "defender_tampering_count": "UNAVAILABLE_PLATFORM",
        }

SUSPICIOUS_PROC_NAMES = {
    "vssadmin.exe","wmic.exe","bcdedit.exe","wbadmin.exe","cipher.exe",
    "sdelete.exe","icacls.exe","attrib.exe","net.exe","net1.exe",
    "taskkill.exe","wevtutil.exe","reg.exe","regsvr32.exe","mshta.exe",
    "wscript.exe","cscript.exe","certutil.exe","bitsadmin.exe","rundll32.exe",
    "powershell_ise.exe","msiexec.exe","expand.exe",
}
CRYPTO_DLLS = {
    "bcrypt.dll","cryptsp.dll","crypt32.dll","advapi32.dll",
    "ncrypt.dll","rsaenh.dll","dpapi.dll",
}
SHADOW_COPY_PROC_NAMES = {"vssadmin.exe", "bcdedit.exe", "wbadmin.exe"}
SHADOW_COPY_CMDLINE_KEYWORDS = ("vssadmin", "shadowcopy", "delete shadows", "resize shadowstorage")
# Signed Microsoft platform components legitimately live under ProgramData;
# an executable there is not evidence of user-writable staging.
TRUSTED_PROGRAMDATA_PREFIXES = (
    "\\programdata\\microsoft\\windows defender\\",
)

# Win32 error codes returned when an image path cannot be read.
_ERROR_ACCESS_DENIED = 5
_VANISH_ERROR_CODES = frozenset({
    87,    # ERROR_INVALID_PARAMETER  - PID no longer exists
    2,     # ERROR_FILE_NOT_FOUND
    3,     # ERROR_PATH_NOT_FOUND
    161,   # ERROR_BAD_PATHNAME
    1508,  # ERROR_PACKAGE_NOT_FOUND  - UWP package resolved away
})

# Authenticode verification results for a running executable.
SIG_VALID = "signed_valid"
SIG_CATALOG_SIGNED = "catalog_signed"
SIG_UNSIGNED = "unsigned"
SIG_INVALID = "signature_invalid"
SIG_UNAVAILABLE = "signature_unavailable"
SIG_STATUSES = (
    SIG_VALID, SIG_CATALOG_SIGNED, SIG_UNSIGNED, SIG_INVALID, SIG_UNAVAILABLE)
# A staged executable we cannot prove is signed stays suspicious.
# SIG_CATALOG_SIGNED is deliberately absent: it is a positive, cryptographic
# result (the file's own digest matched an entry in a catalog whose certificate
# chain this build trusts), not an absence of evidence.
SIG_SUSPICIOUS_STATUSES = (SIG_UNSIGNED, SIG_INVALID, SIG_UNAVAILABLE)
_SIGNATURE_CACHE: Dict[str, Tuple[str, str]] = {}
_SIGNATURE_CACHE_MAX = 512
# Catalog lookups are bounded deliberately. One answer is enough to prove the
# file is catalog-covered, and stopping there is also what keeps the call
# cheap: measured on this host, the first CryptCATAdminEnumCatalogFromHash
# answer costs 3.5-22 ms (and 4.6 ms when it answers "no catalog claims it"),
# while asking for the terminating NULL - i.e. "search the rest of the catalog
# database" - did not return within 20 s for System32 binaries.
_CATINFO_BUFFER_SIZE = 4096
# Catalog containers are parsed to find the signer certificate, so a pathological
# catalog is skipped rather than read whole.
_MAX_CATALOG_FILE_BYTES = 64 << 20
# Catalog chains repeat across files, and building one costs tens of
# milliseconds, so the verdict is remembered per catalog path.
_CATALOG_TRUST_CACHE: Dict[str, Tuple[Optional[bool], str, str]] = {}
_CATALOG_TRUST_CACHE_MAX = 64
_MAX_EVIDENCE_PER_FEATURE = 25
HIGH_ENTROPY_BENIGN_EXTENSIONS = {
    ".zip",".rar",".7z",".gz",".bz2",".xz",".lz4",".zst",".tar",
    ".jpg",".jpeg",".png",".gif",".bmp",".webp",".heic",
    ".mp4",".mkv",".avi",".mov",".wmv",".flv",".mp3",
    ".exe",".dll",".pyd",".so",".whl",".jar",".apk",".ipa",
    ".pdf",".docx",".xlsx",".pptx",
}
ENTROPY_SCAN_DIRS = [
    Path.home() / "Documents",
    Path.home() / "Desktop",
    Path.home() / "Downloads",
]
ENTROPY_SAMPLE_LIMIT = 200
ENTROPY_HIGH_THRESHOLD = 7.0
DEFENDER_SERVICES = {"WinDefend","SecurityHealthService","wscsvc"}

_PRIVATE_NETS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
]

def _is_private_ip(addr: str) -> bool:
    try:
        ip = ipaddress.ip_address(addr)
        return any(ip in net for net in _PRIVATE_NETS)
    except ValueError:
        return True

def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    length = len(data)
    counts: Dict[int, int] = {}
    for b in data:
        counts[b] = counts.get(b, 0) + 1
    entropy = 0.0
    for count in counts.values():
        p = count / length
        if p > 0:
            entropy -= p * math.log2(p)
    return entropy



SYSTEM_PROTECTED_PROCS = {
    "system", "idle", "registry", "smss.exe", "csrss.exe", "wininit.exe",
    "services.exe", "lsass.exe", "svchost.exe", "fontdrvhost.exe", "dwm.exe",
    "memory compression", "secure system"
}

class FastProcessProxy:
    """Lightweight proxy for process info allowing lazy memory_maps on demand."""
    __slots__ = ("info", "pid", "_ps")
    def __init__(self, info_dict: dict):
        self.info = info_dict
        self.pid = info_dict.get("pid", 0)
        self._ps = None

    def memory_maps(self):
        if self._ps is None:
            self._ps = psutil.Process(self.pid)
        return self._ps.memory_maps()


# ── Native Fast Win32 Module Inspection ──────────────────────────────────────
if sys.platform == "win32":
    import ctypes
    import ctypes.wintypes

    _kernel32 = ctypes.windll.kernel32
    _kernel32.CreateToolhelp32Snapshot.argtypes = [ctypes.wintypes.DWORD, ctypes.wintypes.DWORD]
    _kernel32.CreateToolhelp32Snapshot.restype = ctypes.wintypes.HANDLE
    _kernel32.CloseHandle.argtypes = [ctypes.wintypes.HANDLE]
    _kernel32.CloseHandle.restype = ctypes.wintypes.BOOL

    class _MODULEENTRY32(ctypes.Structure):
        _fields_ = [
            ('dwSize', ctypes.wintypes.DWORD),
            ('th32ModuleID', ctypes.wintypes.DWORD),
            ('th32ProcessID', ctypes.wintypes.DWORD),
            ('GlblcntUsage', ctypes.wintypes.DWORD),
            ('ProccntUsage', ctypes.wintypes.DWORD),
            ('modBaseAddr', ctypes.POINTER(ctypes.c_byte)),
            ('modBaseSize', ctypes.wintypes.DWORD),
            ('hModule', ctypes.wintypes.HMODULE),
            ('szModule', ctypes.c_char * 256),
            ('szExePath', ctypes.c_char * 260)
        ]

    _kernel32.Module32First.argtypes = [ctypes.wintypes.HANDLE, ctypes.POINTER(_MODULEENTRY32)]
    _kernel32.Module32First.restype = ctypes.wintypes.BOOL
    _kernel32.Module32Next.argtypes = [ctypes.wintypes.HANDLE, ctypes.POINTER(_MODULEENTRY32)]
    _kernel32.Module32Next.restype = ctypes.wintypes.BOOL

    _INVALID_HANDLE_VALUE = ctypes.wintypes.HANDLE(-1).value

    def _fast_has_crypto_dll_win32(pid: int) -> Optional[bool]:
        # Fast native module table check via Toolhelp32 (<0.001s, no memory query)
        if pid <= 4:
            return False
        # TH32CS_SNAPMODULE (0x8) | TH32CS_SNAPMODULE32 (0x10)
        hSnap = _kernel32.CreateToolhelp32Snapshot(0x00000008 | 0x00000010, pid)
        if not hSnap or hSnap == _INVALID_HANDLE_VALUE:
            return None
        entry = _MODULEENTRY32()
        entry.dwSize = ctypes.sizeof(_MODULEENTRY32)
        has_crypto = False
        try:
            if _kernel32.Module32First(hSnap, ctypes.byref(entry)):
                mod_name = entry.szModule.decode('ansi', errors='ignore').lower()
                if mod_name in CRYPTO_DLLS:
                    has_crypto = True
                else:
                    while _kernel32.Module32Next(hSnap, ctypes.byref(entry)):
                        mod_name = entry.szModule.decode('ansi', errors='ignore').lower()
                        if mod_name in CRYPTO_DLLS:
                            has_crypto = True
                            break
        except Exception:
            pass
        finally:
            _kernel32.CloseHandle(hSnap)
        return has_crypto
else:
    def _fast_has_crypto_dll_win32(pid: int) -> Optional[bool]:
        return None

# ── Native WinVerifyTrust Authenticode Verification ──────────────────────────
if sys.platform == "win32":
    import ctypes
    import ctypes.wintypes

    _WTD_UI_NONE = 2
    _WTD_REVOKE_NONE = 0
    _WTD_CHOICE_FILE = 1
    _WTD_STATEACTION_VERIFY = 1
    _WTD_STATEACTION_CLOSE = 4
    _WTD_REVOCATION_CHECK_NONE = 0x00000010
    _TRUST_E_NOSIGNATURE = 0x800B0100
    # The generic verify action has no registered provider. On such a host no
    # call can classify a signature, so the verifier must be reported unusable
    # instead of answering "unsigned" for every executable.
    _TRUST_PROVIDER_BROKEN_CODES = frozenset({
        0x800B0001,  # TRUST_E_PROVIDER_UNKNOWN
        0x800B0002,  # TRUST_E_ACTION_UNKNOWN
        0x800B0003,  # TRUST_E_SUBJECT_FORM_UNKNOWN
    })
    # A signature exists but cannot be trusted.
    _TRUST_E_INVALID_CODES = frozenset({
        0x800B0004,  # TRUST_E_SUBJECT_NOT_TRUSTED
        0x800B0101,  # CERT_E_EXPIRED
        0x800B0103,  # TRUST_E_SIP_SIGNATURE
        0x800B0104,  # CERT_E_PURPOSE
        0x800B0109,  # CERT_E_UNTRUSTEDROOT
        0x800B010A,  # CERT_E_CN_NO_MATCH
        0x800B0114,  # CERT_E_REVOKED
        0x80096010,  # TRUST_E_BAD_DIGEST
    })
    _CERT_QUERY_OBJECT_FILE = 0x00000001
    _CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBEDDED = 1 << 10
    # A catalog (.cat) is a *detached* PKCS#7 SignedData, i.e. content type
    # CERT_QUERY_CONTENT_PKCS7_SIGNED (10), which is the same 1 << 10 mask the
    # embedded path already passes; measured to parse real Windows catalogs.
    _CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED = 1 << 10
    _CERT_QUERY_FORMAT_FLAG_BINARY = 1 << 0
    # wincrypt.h names bit 0 "binary", but on a host whose trust provider is
    # broken CryptQueryObject only accepts bit 1 for an embedded Authenticode
    # blob (measured: bit 0 and bit 3 fail with last error 0, bit 1 succeeds and
    # reports format type 1). Every call site uses the accepted mask.
    _CERT_QUERY_FORMAT_FLAG_ACCEPTED = 1 << 1
    _CERT_NAME_SIMPLE_DISPLAY_TYPE = 4

    class _GUID(ctypes.Structure):
        _fields_ = [
            ("Data1", ctypes.wintypes.ULONG),
            ("Data2", ctypes.wintypes.USHORT),
            ("Data3", ctypes.wintypes.USHORT),
            ("Data4", ctypes.c_ubyte * 8),
        ]

    # WINTRUST_ACTION_GENERIC_VERIFY_V2 {00AAC56B-CD44-11d0-8CC2-00805F99E487}
    _WTD_ACTION_GENERIC_VERIFY = _GUID(
        0x00AAC56B, 0xCD44, 0x11D0,
        (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0x80, 0x5F, 0x99, 0xE4, 0x87),
    )

    class _WINTRUST_FILE_INFO(ctypes.Structure):
        _fields_ = [
            ("cbStruct", ctypes.wintypes.DWORD),
            ("pcwszFilePath", ctypes.c_wchar_p),
            ("hFile", ctypes.wintypes.HANDLE),
            ("pgKnownSubject", ctypes.POINTER(_GUID)),
        ]

    class _WINTRUST_DATA(ctypes.Structure):
        _fields_ = [
            ("cbStruct", ctypes.wintypes.DWORD),
            ("pPolicyCallbackData", ctypes.c_void_p),
            ("pSIPClientData", ctypes.c_void_p),
            ("dwUIChoice", ctypes.wintypes.DWORD),
            ("fdwRevocationChecks", ctypes.wintypes.DWORD),
            ("dwUnionChoice", ctypes.wintypes.DWORD),
            ("pFile", ctypes.POINTER(_WINTRUST_FILE_INFO)),
            ("dwStateAction", ctypes.wintypes.DWORD),
            ("hWVTStateData", ctypes.c_void_p),
            ("pwszURLReference", ctypes.c_wchar_p),
            ("dwProvFlags", ctypes.wintypes.DWORD),
            ("dwUIContext", ctypes.wintypes.DWORD),
        ]

    _wintrust_dll = None

    def _get_wintrust():
        global _wintrust_dll
        if _wintrust_dll is None:
            dll = ctypes.WinDLL("wintrust")
            dll.WinVerifyTrust.restype = ctypes.c_long
            dll.WinVerifyTrust.argtypes = [
                ctypes.c_void_p,
                ctypes.POINTER(_GUID),
                ctypes.POINTER(_WINTRUST_DATA),
            ]
            _wintrust_dll = dll
        return _wintrust_dll

    def _wintrust_verify(path: str) -> int:
        """Run WinVerifyTrust on *path* and always release the state handle.

        Returns the raw HRESULT; 0 means the signature is present and valid.
        Revocation checking is disabled so verification never reaches the network.
        """
        file_info = _WINTRUST_FILE_INFO()
        file_info.cbStruct = ctypes.sizeof(file_info)
        file_info.pcwszFilePath = path
        file_info.hFile = None
        file_info.pgKnownSubject = None

        data = _WINTRUST_DATA()
        data.cbStruct = ctypes.sizeof(data)
        data.dwUIChoice = _WTD_UI_NONE
        data.fdwRevocationChecks = _WTD_REVOKE_NONE
        data.dwUnionChoice = _WTD_CHOICE_FILE
        data.pFile = ctypes.pointer(file_info)
        data.dwStateAction = _WTD_STATEACTION_VERIFY
        data.dwProvFlags = _WTD_REVOCATION_CHECK_NONE

        dll = _get_wintrust()
        try:
            result = dll.WinVerifyTrust(
                None, ctypes.byref(_WTD_ACTION_GENERIC_VERIFY), ctypes.byref(data))
        finally:
            # Release the catalog state handle even when verification failed;
            # otherwise every scan leaks one handle per candidate executable.
            if data.hWVTStateData:
                close_data = _WINTRUST_DATA()
                close_data.cbStruct = ctypes.sizeof(close_data)
                close_data.dwUIChoice = _WTD_UI_NONE
                close_data.dwUnionChoice = _WTD_CHOICE_FILE
                close_data.pFile = ctypes.pointer(file_info)
                close_data.dwStateAction = _WTD_STATEACTION_CLOSE
                close_data.hWVTStateData = data.hWVTStateData
                try:
                    dll.WinVerifyTrust(
                        None, ctypes.byref(_WTD_ACTION_GENERIC_VERIFY),
                        ctypes.byref(close_data))
                except Exception:
                    pass
        return int(result) & 0xFFFFFFFF

    def _wintrust_signer(path: str) -> str:
        """Best-effort signer subject name; empty when it cannot be resolved.

        Handles are 64-bit, so every return type must be declared explicitly;
        an undeclared restype truncates them to an invalid pointer.
        """
        try:
            crypt32 = ctypes.WinDLL("crypt32")
            D = ctypes.wintypes.DWORD
            VP = ctypes.c_void_p
            crypt32.CryptQueryObject.restype = ctypes.c_bool
            crypt32.CryptQueryObject.argtypes = [
                D, VP, D, D, D,
                ctypes.POINTER(D), ctypes.POINTER(D), ctypes.POINTER(D),
                ctypes.POINTER(VP), ctypes.POINTER(VP), ctypes.POINTER(VP),
            ]
            crypt32.CertEnumCertificatesInStore.restype = VP
            crypt32.CertEnumCertificatesInStore.argtypes = [VP, VP]
            crypt32.CertGetNameStringW.restype = D
            crypt32.CertGetNameStringW.argtypes = [VP, D, D, VP, VP, D]
            crypt32.CertFreeCertificateContext.argtypes = [VP]
            crypt32.CertCloseStore.argtypes = [VP, D]
            crypt32.CryptMsgClose.argtypes = [VP]

            encoding = D()
            content_type = D()
            format_type = D()
            store = VP()
            msg = VP()
            name_buf = ctypes.create_unicode_buffer(path)
            ok = crypt32.CryptQueryObject(
                _CERT_QUERY_OBJECT_FILE,
                ctypes.cast(name_buf, VP),
                _CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBEDDED,
                _CERT_QUERY_FORMAT_FLAG_ACCEPTED,
                0,
                ctypes.byref(encoding), ctypes.byref(content_type),
                ctypes.byref(format_type), ctypes.byref(store),
                ctypes.byref(msg), None,
            )
            if not ok or not store:
                return ""
            try:
                cert = crypt32.CertEnumCertificatesInStore(store, None)
                if not cert:
                    return ""
                try:
                    buf = ctypes.create_unicode_buffer(256)
                    n = crypt32.CertGetNameStringW(
                        cert, _CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None,
                        ctypes.cast(buf, VP), 256)
                    return buf.value if n and n > 1 else ""
                finally:
                    crypt32.CertFreeCertificateContext(cert)
            finally:
                crypt32.CertCloseStore(store, 0)
                if msg:
                    crypt32.CryptMsgClose(msg)
        except Exception:
            return ""
        return ""

    # ── crypt32 Authenticode fallback ────────────────────────────────────────
    # On a host whose generic WinVerifyTrust provider is unregistered every
    # executable answers TRUST_E_PROVIDER_UNKNOWN, so nothing can be classified
    # and every staged vendor binary stays flagged. The primitives below answer
    # the same two questions the provider answers - does this signature cover
    # this exact content, and is the signer chain trusted - without a trust
    # provider, without UI and without reaching the network.
    _CERT_CHAIN_POLICY_BASE = 1
    _CERT_CHAIN_POLICY_AUTHENTICODE = 2
    _CMSG_CONTENT_PARAM = 2
    _IMAGE_DIR_ENTRY_SECURITY = 4
    _WIN_CERT_TYPE_PKCS_SIGNED_DATA = 2
    _CERT_E_EXPIRED = 0x800B0101
    _MAX_SIGNED_CONTENT_BYTES = 1 << 20
    # Attribute OIDs whose presence in the PKCS#7 proves the signature was
    # timestamped; that is what keeps an expired signer valid.
    _COUNTERSIGNATURE_OID_DER = (
        bytes.fromhex("2a864886f70d010904"),    # pkcs#9 counterSignature
        bytes.fromhex("2b060104018237030301"),  # 1.3.6.1.4.1.311.3.3.1
        bytes.fromhex("2b060104018237030306"),  # 1.3.6.1.4.1.311.3.3.6 rfc3161
    )
    _DIGEST_OID_TO_ALGO = {
        "1.2.840.113549.2.5": "MD5",
        "1.3.14.3.2.26": "SHA1",
        "2.16.840.1.101.3.4.2.1": "SHA256",
        "2.16.840.1.101.3.4.2.2": "SHA384",
        "2.16.840.1.101.3.4.2.3": "SHA512",
    }
    _DIGEST_LENGTHS = (16, 20, 28, 32, 48, 64)

    class _CertEnhKeyUsage(ctypes.Structure):
        _fields_ = [
            ("cUsageIdentifier", ctypes.wintypes.DWORD),
            ("rgpszUsageIdentifier", ctypes.POINTER(ctypes.c_wchar_p)),
        ]

    class _CertChainPara(ctypes.Structure):
        _fields_ = [("cbSize", ctypes.wintypes.DWORD),
                    ("RequestedUsage", _CertEnhKeyUsage)]

    class _CertTrustStatus(ctypes.Structure):
        _fields_ = [("dwErrorStatus", ctypes.wintypes.DWORD),
                    ("dwInfoStatus", ctypes.wintypes.DWORD)]

    class _CertChainElement(ctypes.Structure):
        _fields_ = [
            ("cbSize", ctypes.wintypes.DWORD),
            ("pCertContext", ctypes.c_void_p),
            ("TrustStatus", _CertTrustStatus),
            ("pRevocationInfo", ctypes.c_void_p),
            ("pExtraInfo", ctypes.c_void_p),
            ("pOidInfo", ctypes.c_void_p),
        ]

    class _CertChain(ctypes.Structure):
        _fields_ = [
            ("cbSize", ctypes.wintypes.DWORD),
            ("TrustStatus", _CertTrustStatus),
            ("cElement", ctypes.wintypes.DWORD),
            ("rgElement", ctypes.POINTER(ctypes.POINTER(_CertChainElement))),
            ("pChainContext", ctypes.c_void_p),
        ]

    class _CertChainContext(ctypes.Structure):
        _fields_ = [
            ("cbSize", ctypes.wintypes.DWORD),
            ("TrustStatus", _CertTrustStatus),
            ("cChain", ctypes.wintypes.DWORD),
            ("rgpChain", ctypes.POINTER(ctypes.POINTER(_CertChain))),
            ("cErrorStatus", ctypes.wintypes.DWORD),
            ("rgErrorStatus", ctypes.c_void_p),
        ]

    class _CertChainPolicyPara(ctypes.Structure):
        _fields_ = [("cbSize", ctypes.wintypes.DWORD),
                    ("dwFlags", ctypes.wintypes.DWORD),
                    ("pvExtraParams", ctypes.c_void_p)]

    class _CertChainPolicyStatus(ctypes.Structure):
        _fields_ = [("cbSize", ctypes.wintypes.DWORD),
                    ("dwError", ctypes.wintypes.DWORD),
                    ("lChainIndex", ctypes.c_long),
                    ("lElementIndex", ctypes.c_long),
                    ("pvExtraInfo", ctypes.c_void_p)]

    class _AuthenticodePolicyPara(ctypes.Structure):
        _fields_ = [
            ("cbSize", ctypes.wintypes.DWORD),
            ("ftTime", ctypes.wintypes.FILETIME),
            ("pvCryptMsg", ctypes.c_void_p),
            ("pwszOidUrl", ctypes.c_wchar_p),
            ("fVerifyIndirectData", ctypes.wintypes.BOOL),
        ]

    class _CertContext(ctypes.Structure):
        """Public CERT_CONTEXT; on x64 the encoded blob sits at offset 8."""
        _fields_ = [("cbSize", ctypes.wintypes.DWORD),
                    ("pbCertEncoded", ctypes.c_void_p),
                    ("cbCertEncoded", ctypes.wintypes.DWORD),
                    ("pCertInfo", ctypes.c_void_p),
                    ("hCertStore", ctypes.c_void_p)]

    _POLICY_OID_BASE = None
    _POLICY_OID_AUTHENTICODE = None

    _crypt32_dll = None
    _catadmin_dll = None
    _kernel32_dll = None

    def _get_crypt32():
        """crypt32 with the fallback prototypes declared, or None if unusable.

        Return types are mandatory: an undeclared restype truncates a 64-bit
        handle to 32 bits, and the handle is then an invalid pointer.
        """
        global _crypt32_dll
        if _crypt32_dll is not None:
            return _crypt32_dll
        try:
            global _POLICY_OID_BASE, _POLICY_OID_AUTHENTICODE
            dll = ctypes.WinDLL("crypt32", use_last_error=True)
            D = ctypes.wintypes.DWORD
            VP = ctypes.c_void_p
            dll.CryptQueryObject.restype = ctypes.c_bool
            dll.CryptQueryObject.argtypes = [
                D, VP, D, D, D, ctypes.POINTER(D), ctypes.POINTER(D),
                ctypes.POINTER(D), ctypes.POINTER(VP), ctypes.POINTER(VP),
                ctypes.POINTER(VP)]
            dll.CryptMsgGetParam.restype = ctypes.c_bool
            dll.CryptMsgGetParam.argtypes = [VP, D, D, VP, ctypes.POINTER(D)]
            dll.CryptMsgClose.argtypes = [VP]
            dll.CertCloseStore.argtypes = [VP, D]
            dll.CertEnumCertificatesInStore.restype = VP
            dll.CertEnumCertificatesInStore.argtypes = [VP, VP]
            dll.CertFreeCertificateContext.argtypes = [VP]
            dll.CertGetNameStringW.restype = D
            dll.CertGetNameStringW.argtypes = [VP, D, D, VP, VP, D]
            dll.CertGetCertificateChain.restype = ctypes.c_bool
            dll.CertGetCertificateChain.argtypes = [
                VP, VP, VP, VP, ctypes.POINTER(_CertChainPara), D, VP,
                ctypes.POINTER(VP)]
            dll.CertFreeCertificateChain.argtypes = [VP]
            dll.CertVerifyCertificateChainPolicy.restype = ctypes.c_bool
            dll.CertVerifyCertificateChainPolicy.argtypes = [
                ctypes.c_wchar_p, VP, ctypes.POINTER(_CertChainPolicyPara),
                ctypes.POINTER(_CertChainPolicyStatus)]
            # Chain policy OIDs are documented as integer-valued LPCWSTRs.
            _POLICY_OID_BASE = ctypes.cast(_CERT_CHAIN_POLICY_BASE,
                                           ctypes.c_wchar_p)
            _POLICY_OID_AUTHENTICODE = ctypes.cast(_CERT_CHAIN_POLICY_AUTHENTICODE,
                                                   ctypes.c_wchar_p)
            _crypt32_dll = dll
        except Exception:
            return None
        return _crypt32_dll

    def _get_catadmin():
        """wintrust's catalog-admin context APIs, or None when unavailable.

        CryptCATAdminCalcHashFromFileHandle2 is what makes the fallback honest:
        it hashes exactly the byte ranges Authenticode covers, so the signed
        digest can be compared against the file as it is on disk right now.
        """
        global _catadmin_dll
        if _catadmin_dll is not None:
            return _catadmin_dll
        try:
            dll = ctypes.WinDLL("wintrust", use_last_error=True)
            D = ctypes.wintypes.DWORD
            VP = ctypes.c_void_p
            dll.CryptCATAdminAcquireContext2.restype = ctypes.c_bool
            dll.CryptCATAdminAcquireContext2.argtypes = [
                ctypes.POINTER(VP), VP, ctypes.c_wchar_p, VP, D]
            dll.CryptCATAdminReleaseContext.restype = ctypes.c_bool
            dll.CryptCATAdminReleaseContext.argtypes = [VP, D]
            dll.CryptCATAdminCalcHashFromFileHandle2.restype = ctypes.c_bool
            dll.CryptCATAdminCalcHashFromFileHandle2.argtypes = [
                VP, VP, ctypes.POINTER(D), VP, D]
            # Membership enumeration: given a file digest, which catalogs
            # certify it. The result is a catalog context handle, so restype
            # must be a pointer-sized type or a 64-bit handle is truncated.
            dll.CryptCATAdminEnumCatalogFromHash.restype = VP
            dll.CryptCATAdminEnumCatalogFromHash.argtypes = [
                VP, ctypes.POINTER(ctypes.c_ubyte), D, D, ctypes.POINTER(VP)]
            dll.CryptCATCatalogInfoFromContext.restype = ctypes.c_bool
            dll.CryptCATCatalogInfoFromContext.argtypes = [VP, VP, D]
            _catadmin_dll = dll
        except Exception:
            return None
        return _catadmin_dll

    def _get_file_kernel32():
        global _kernel32_dll
        if _kernel32_dll is not None:
            return _kernel32_dll
        try:
            dll = ctypes.WinDLL("kernel32", use_last_error=True)
            D = ctypes.wintypes.DWORD
            VP = ctypes.c_void_p
            dll.CreateFileW.restype = VP
            dll.CreateFileW.argtypes = [
                ctypes.c_wchar_p, D, D, VP, D, D, VP]
            dll.CloseHandle.argtypes = [VP]
            _kernel32_dll = dll
        except Exception:
            return None
        return _kernel32_dll

    # ── minimal DER reading ──────────────────────────────────────────────────
    def _handle_addr(handle):
        """Address held by a c_void_p, a ctypes POINTER or a raw int.

        POINTER instances expose ``.contents`` but no ``.value``, so reading
        ``.value`` off a double pointer yields AttributeError and the caller
        silently loses the chain it just built.
        """
        if handle is None:
            return 0
        if isinstance(handle, int):
            return handle
        value = getattr(handle, "value", None)
        if value is not None:
            return value
        try:
            return ctypes.cast(handle, ctypes.c_void_p).value or 0
        except (TypeError, ValueError):
            return 0

    def _der_tlv(buf, pos):
        """(tag, value_bytes, next_offset) for the TLV at *pos*."""
        tag = buf[pos]
        pos += 1
        first = buf[pos]
        pos += 1
        if first < 0x80:
            length = first
        else:
            n = first & 0x7F
            length = int.from_bytes(buf[pos:pos + n], "big")
            pos += n
        return tag, buf[pos:pos + length], pos + length

    def _der_children(value):
        out, pos = [], 0
        while pos < len(value):
            tag, child, pos = _der_tlv(value, pos)
            out.append((tag, child))
        return out

    def _der_oid_text(raw):
        parts = [str(raw[0] // 40), str(raw[0] % 40)]
        val = 0
        for byte in raw[1:]:
            val = (val << 7) | (byte & 0x7F)
            if not byte & 0x80:
                parts.append(str(val))
                val = 0
        return ".".join(parts)

    _DER_CONSTRUCTED = (0x30, 0x31, 0xA0, 0xA1)

    def _find_signed_image_digest(content):
        """(algorithm, digest) recorded for the image, or None.

        The search is depth-first over DER sequences rather than a fixed path,
        so it does not depend on how PKCS#7 nests ContentInfo/SignedData, and it
        does not need an undocumented crypt32 struct layout.
        """
        stack = [content]
        seen = 0
        while stack and seen < 400:
            seen += 1
            blob = stack.pop()
            try:
                children = _der_children(blob)
            except (IndexError, ValueError):
                continue
            for i, (tag, val) in enumerate(children):
                nxt = children[i + 1] if i + 1 < len(children) else None
                oid = None
                if tag == 0x06:
                    oid = _der_oid_text(val)
                elif tag in _DER_CONSTRUCTED:
                    try:
                        inner = _der_children(val)
                    except (IndexError, ValueError):
                        inner = []
                    if inner and inner[0][0] == 0x06:
                        oid = _der_oid_text(inner[0][1])
                    stack.append(val)
                else:
                    continue
                if oid in _DIGEST_OID_TO_ALGO and nxt is not None:
                    if nxt[0] == 0x04 and len(nxt[1]) in _DIGEST_LENGTHS:
                        return _DIGEST_OID_TO_ALGO[oid], nxt[1]
            for tag, val in children:
                if tag in _DER_CONSTRUCTED:
                    stack.append(val)
        return None

    def _asn_time(tag, raw):
        """UTCTime/GeneralizedTime text -> Windows FILETIME, or None."""
        try:
            digits = "".join(ch for ch in raw.decode("ascii") if ch.isdigit())
        except (UnicodeDecodeError, AttributeError):
            return None
        if tag == 0x17 and len(digits) >= 10:
            yy = int(digits[0:2])
            year = yy + (2000 if yy < 70 else 1900)
            rest = digits[2:]
        elif tag == 0x18 and len(digits) >= 12:
            year = int(digits[0:4])
            rest = digits[4:]
        else:
            return None
        try:
            unix = calendar.timegm((int(year), int(rest[0:2]), int(rest[2:4]),
                                    int(rest[4:6]), int(rest[6:8]),
                                    int(rest[8:10]), 0, 0, 0))
        except (ValueError, OverflowError):
            return None
        if unix < -11644473600:
            return None
        return (unix + 11644473600) * 10 ** 7

    def _cert_validity(cert):
        """(not_before, not_after) FILETIME for a certificate context.

        crypt32 exposes no property id for validity dates, so the
        ``validity SEQUENCE { Time, Time }`` inside the encoded certificate is
        located with the DER reader above.
        """
        try:
            ctx = _CertContext.from_address(_handle_addr(cert))
            if not ctx.pbCertEncoded or not ctx.cbCertEncoded:
                return (None, None)
            der = ctypes.string_at(ctx.pbCertEncoded, ctx.cbCertEncoded)
        except (ValueError, OSError):
            return (None, None)
        stack = [der]
        seen = 0
        while stack and seen < 400:
            seen += 1
            try:
                children = _der_children(stack.pop())
            except (IndexError, ValueError):
                continue
            if (len(children) == 2 and children[0][0] in (0x17, 0x18)
                    and children[1][0] in (0x17, 0x18)):
                return (_asn_time(children[0][0], children[0][1]),
                        _asn_time(children[1][0], children[1][1]))
            for tag, val in children:
                if tag in _DER_CONSTRUCTED or tag in (0xA2, 0xA3):
                    stack.append(val)
        return (None, None)

    # ── signer identity ──────────────────────────────────────────────────────
    _OID_BASIC_CONSTRAINTS = bytes.fromhex("551d13")
    _OID_EXT_KEY_USAGE = bytes.fromhex("551d25")
    _OID_EKU_CODE_SIGNING = bytes.fromhex("2b06010505070303")

    def _cert_der(cert):
        """Encoded certificate bytes for a context handle, or None."""
        try:
            ctx = _CertContext.from_address(_handle_addr(cert))
            if not ctx.pbCertEncoded or not ctx.cbCertEncoded:
                return None
            return ctypes.string_at(ctx.pbCertEncoded, ctx.cbCertEncoded)
        except (ValueError, OSError):
            return None

    def _der_extension_value(der, oid):
        """Value of the OCTET STRING carrying extension *oid*, or None.

        Every constructed tag is descended into, because the extensions live
        under ``[3]`` (0xA3) rather than a SEQUENCE.
        """
        stack, seen = [der], 0
        while stack and seen < 4000:
            seen += 1
            blob = stack.pop()
            try:
                children = _der_children(blob)
            except (IndexError, ValueError):
                continue
            if children and children[0][0] == 0x06 and children[0][1] == oid:
                for tag, val in children[1:]:
                    if tag == 0x04:
                        return val
                return b""
            for tag, val in children:
                if (tag & 0x20) or tag in (0x03, 0x04):
                    stack.append(val)
        return None

    def _cert_is_ca(der):
        """basicConstraints asserts cA = TRUE."""
        value = _der_extension_value(der, _OID_BASIC_CONSTRAINTS)
        return bool(value) and b"\x01\x01\xff" in value

    def _cert_code_signs(der):
        """Extended key usage lists id-kp-code-signing."""
        value = _der_extension_value(der, _OID_EXT_KEY_USAGE)
        return bool(value) and _OID_EKU_CODE_SIGNING in value

    def _cert_issuer_and_serial(der):
        """(issuer value, serial value) taken from tbsCertificate, or None."""
        try:
            _, outer, _ = _der_tlv(der, 0)
            top = _der_children(outer)
            if not top or top[0][0] != 0x30:
                return None
            children = _der_children(top[0][1])
        except (IndexError, ValueError):
            return None
        if children and children[0][0] == 0xA0:
            children = children[1:]
        if (len(children) < 3 or children[0][0] != 0x02
                or children[1][0] != 0x30 or children[2][0] != 0x30):
            return None
        return (children[2][1], children[0][1])

    def _pkcs7_signer_ids(pkcs7):
        """(issuer, serial) pairs named by the PKCS#7 signerInfos, in order."""
        try:
            _, content_info, _ = _der_tlv(pkcs7, 0)
            signed_data = None
            for tag, val in _der_children(content_info):
                if tag == 0xA0:
                    inner = _der_children(val)
                    if inner and inner[0][0] == 0x30:
                        signed_data = inner[0][1]
                        break
            if signed_data is None:
                return []
            signer_infos = []
            for tag, val in reversed(_der_children(signed_data)):
                if tag == 0x31:
                    signer_infos = _der_children(val)
                    break
        except (IndexError, ValueError):
            return []
        ids = []
        for tag, val in signer_infos:
            if tag != 0x30:
                continue
            try:
                info = _der_children(val)
            except (IndexError, ValueError):
                continue
            if len(info) < 2 or info[0][0] != 0x02 or info[1][0] != 0x30:
                continue
            try:
                sid = _der_children(info[1][1])
            except (IndexError, ValueError):
                continue
            if len(sid) == 2 and sid[0][0] == 0x30 and sid[1][0] == 0x02:
                ids.append((sid[0][1], sid[1][1]))
        return ids

    def _select_signer_cert(crypt32, store, pkcs7):
        """The certificate that actually signed the image, or None.

        ``CertEnumCertificatesInStore`` order is not specified, and measured on
        this host the first entry is an *intermediate CA* for msedge, kernel32
        and python, so chaining from it judges the wrong chain and reports the
        CA's name as the signer. The real signer is named by the
        issuerAndSerialNumber inside the PKCS#7 signerInfos. When that cannot be
        decoded the fallback is the only end-entity certificate in the blob that
        is valid for code signing - a co-embedded timestamping leaf stays out
        because its EKU differs. Zero or several candidates is "no answer",
        never "trusted".
        """
        ids = _pkcs7_signer_ids(pkcs7) if pkcs7 else []

        def matches(der):
            if not der:
                return False
            if ids:
                ident = _cert_issuer_and_serial(der)
                return ident is not None and ident in ids
            return not _cert_is_ca(der) and _cert_code_signs(der)

        chosen = []
        index = 0
        cert = crypt32.CertEnumCertificatesInStore(store, None)
        while cert:
            if matches(_cert_der(cert)):
                chosen.append(index)
            index += 1
            nxt = crypt32.CertEnumCertificatesInStore(store, cert)
            if not nxt:
                break
            cert = nxt
        if len(chosen) != 1:
            return None
        # Re-enumerate: passing a context to the next call frees it, so the
        # handle from the first pass is not usable. Passing NULL restarts.
        index = 0
        cert = crypt32.CertEnumCertificatesInStore(store, None)
        while cert:
            if index == chosen[0]:
                return cert
            index += 1
            nxt = crypt32.CertEnumCertificatesInStore(store, cert)
            if not nxt:
                return None
            cert = nxt
        return None

    # ── PE container ─────────────────────────────────────────────────────────
    def _pe_embedded_pkcs7(path: str):
        """Embedded Authenticode blob: DER bytes, b"" for "none present", or
        None when the container could not be parsed.

        ``None`` and ``b""`` must stay distinct - reading a parse failure as
        "unsigned" would invent evidence, and reading it as "signed" would drop
        real evidence.
        """
        try:
            with open(path, "rb") as fh:
                head = fh.read(0x40)
                if len(head) < 0x40 or head[:2] != b"MZ":
                    return None
                e_lfanew = int.from_bytes(head[0x3C:0x40], "little")
                if e_lfanew <= 0:
                    return None
                fh.seek(e_lfanew)
                if fh.read(4) != b"PE\0\0":
                    return None
                fh.seek(e_lfanew + 24)
                magic = int.from_bytes(fh.read(2), "little")
                if magic not in (0x10B, 0x107, 0x20B):
                    return None
                # IMAGE_DIRECTORY_ENTRY_SECURITY is entry 4 and its "virtual
                # address" is a raw file offset, which is why the table can be
                # read without mapping the image.
                dd_base = e_lfanew + 24 + (96 if magic == 0x10B else 112)
                fh.seek(dd_base + 8 * _IMAGE_DIR_ENTRY_SECURITY)
                entry = fh.read(8)
                offset = int.from_bytes(entry[:4], "little")
                size = int.from_bytes(entry[4:8], "little")
                file_size = fh.seek(0, 2)
                if not offset or not size:
                    return b""
                if offset + 8 > file_size or offset + size > file_size:
                    return None
                fh.seek(offset)
                hdr = fh.read(8)
                blob_len = int.from_bytes(hdr[:4], "little")
                blob_type = int.from_bytes(hdr[6:8], "little")
                if blob_type != _WIN_CERT_TYPE_PKCS_SIGNED_DATA:
                    return None
                if blob_len < 8 or offset + blob_len > file_size:
                    return None
                fh.seek(offset + 8)
                return fh.read(min(blob_len - 8, size))
        except OSError:
            return None

    def _cert_display_name(crypt32, cert) -> str:
        try:
            buf = ctypes.create_unicode_buffer(256)
            n = crypt32.CertGetNameStringW(
                cert, _CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None,
                ctypes.cast(buf, ctypes.c_void_p), 256)
            return buf.value if n and n > 1 else ""
        except Exception:
            return ""

    def _chain_policy_error(crypt32, chain_ctx, policy_oid, extra=None):
        """dwError from one chain policy call, or None if the call failed."""
        para = _CertChainPolicyPara()
        para.cbSize = ctypes.sizeof(para)
        if extra is not None:
            para.pvExtraParams = ctypes.cast(ctypes.byref(extra), ctypes.c_void_p)
        status = _CertChainPolicyStatus()
        status.cbSize = ctypes.sizeof(status)
        if not crypt32.CertVerifyCertificateChainPolicy(
                policy_oid, chain_ctx, ctypes.byref(para), ctypes.byref(status)):
            return None
        return int(status.dwError)

    def _chain_validity_window(crypt32, chain_ctx):
        """A FILETIME inside every certificate's validity range, or None."""
        try:
            cc = _CertChainContext.from_address(_handle_addr(chain_ctx))
            if cc.cChain < 1:
                return None
            chain = _CertChain.from_address(_handle_addr(cc.rgpChain[0]))
            low, high = 0, None
            for i in range(chain.cElement):
                el = _CertChainElement.from_address(_handle_addr(chain.rgElement[i]))
                before, after = _cert_validity(el.pCertContext)
                if not before or not after:
                    return None
                low = max(low, before)
                high = after if high is None else min(high, after)
            if high is None or low >= high:
                return None
            return (low + high) // 2
        except (ValueError, OSError, AttributeError):
            return None

    def _os_image_digest(path: str, algo: str):
        """Authenticode image digest for *path* as the OS computes it."""
        catadmin_dll = _get_catadmin()
        kernel32 = _get_file_kernel32()
        if catadmin_dll is None or kernel32 is None:
            return None
        VP = ctypes.c_void_p
        admin = VP()
        if not catadmin_dll.CryptCATAdminAcquireContext2(
                ctypes.byref(admin), None, ctypes.c_wchar_p(algo), None, 0):
            return None
        handle = None
        try:
            handle = kernel32.CreateFileW(
                path, 0x80000000, 0x3, None, 3, 0, None)  # read, share rwd, open existing
            if not handle or handle in (-1, 0xFFFFFFFFFFFFFFFF):
                return None
            size = ctypes.wintypes.DWORD(0)
            if not catadmin_dll.CryptCATAdminCalcHashFromFileHandle2(
                    admin, handle, ctypes.byref(size), None, 0):
                return None
            if not size.value or size.value not in _DIGEST_LENGTHS:
                return None
            buf = ctypes.create_string_buffer(size.value)
            if not catadmin_dll.CryptCATAdminCalcHashFromFileHandle2(
                    admin, handle, ctypes.byref(size), buf, 0):
                return None
            return buf.raw[:size.value]
        finally:
            if handle:
                kernel32.CloseHandle(VP(handle))
            catadmin_dll.CryptCATAdminReleaseContext(admin, 0)

    def _catalog_path_from_context(catadmin, cat_ctx) -> str:
        """The ``.cat`` file a catalog context refers to, or "".

        ``CryptCATCatalogInfoFromContext`` on this build writes the catalog path
        as an inline UTF-16LE string at offset +4 of the caller's buffer; the
        documented CATINFO layout, where those bytes would be pointers, does not
        apply (measured: the words at every documented member offset decode as
        the path text itself). The buffer is therefore read as raw bytes. A
        structure with ``c_wchar_p`` fields treats that text as a pointer and
        access-violates, which ctypes cannot raise.
        """
        VP = ctypes.c_void_p
        D = ctypes.wintypes.DWORD
        buf = ctypes.create_string_buffer(_CATINFO_BUFFER_SIZE)
        ctypes.memset(ctypes.byref(buf), 0, _CATINFO_BUFFER_SIZE)
        ctypes.cast(ctypes.byref(buf), ctypes.POINTER(D)).contents.value = \
            _CATINFO_BUFFER_SIZE
        if not catadmin.CryptCATCatalogInfoFromContext(
                VP(cat_ctx), ctypes.cast(buf, VP), 0):
            return ""
        raw = buf.raw
        units = []
        pos = 4
        while pos + 1 < len(raw):
            chunk = raw[pos:pos + 2]
            if chunk == b"\x00\x00":
                break
            units.append(chunk.decode("utf-16-le", "replace"))
            pos += 2
        return "".join(units)

    def _catalog_membership(path: str) -> Optional[List[str]]:
        """Catalog files that certify *path*, matched by the file's own digest.

        Returns ``None`` when the question could not be answered, ``[]`` when
        the OS computed the digest and no catalog claims it, and otherwise the
        catalog paths. The distinction matters: "no catalog claims it" is
        evidence, "the question could not be asked" is not.

        This is what separates a catalog-signed file from a genuinely unsigned
        one without trusting any directory. The match is made by wintrust over
        the bytes of this exact file (``CryptCATAdminCalcHashFromFileHandle2``),
        so a tampered copy loses membership, and no path or signer-name
        whitelist is consulted.
        """
        catadmin = _get_catadmin()
        kernel32 = _get_file_kernel32()
        if catadmin is None or kernel32 is None:
            return None
        VP = ctypes.c_void_p
        D = ctypes.wintypes.DWORD
        admin = VP()
        if not catadmin.CryptCATAdminAcquireContext2(
                ctypes.byref(admin), None, ctypes.c_wchar_p("sha256"), None, 0):
            return None
        handle = None
        try:
            handle = kernel32.CreateFileW(path, 0x80000000, 0x3, None, 3, 0, None)
            if not handle or handle in (-1, 0xFFFFFFFFFFFFFFFF):
                return None
            size = D(0)
            if not catadmin.CryptCATAdminCalcHashFromFileHandle2(
                    admin, handle, ctypes.byref(size), None, 0):
                return None
            if not size.value or size.value not in _DIGEST_LENGTHS:
                return None
            blob_buf = ctypes.create_string_buffer(size.value)
            if not catadmin.CryptCATAdminCalcHashFromFileHandle2(
                    admin, handle, ctypes.byref(size), blob_buf, 0):
                return None
            digest = (ctypes.c_ubyte * size.value).from_buffer_copy(
                blob_buf.raw[:size.value])
            # Exactly one enumeration call. The cursor is both the enumeration
            # state and the result slot: writing the returned handle into it
            # truncates enumeration to a single catalog (measured), and the
            # context belongs to the enumerator, so releasing it after the call
            # corrupts the heap (measured STATUS_HEAP_CORRUPTION 0xC0000374).
            # Asking for a second answer, or for the terminating NULL, is what
            # makes wintrust search the whole catalog database - over 20 s per
            # file measured here - and one certified catalog is already the
            # answer this function is asked for.
            cursor = VP()
            cat = catadmin.CryptCATAdminEnumCatalogFromHash(
                admin, digest, size.value, 0, ctypes.byref(cursor))
            if not cat:
                return []
            text = _catalog_path_from_context(catadmin, cat)
            # A context that cannot be named proves nothing, and must not be
            # reported as "no catalog claims this file".
            return [text] if text else None
        finally:
            if handle:
                kernel32.CloseHandle(VP(handle))
            catadmin.CryptCATAdminReleaseContext(admin, 0)

    def _catalog_signature_state(cat_path: str):
        """Judge the signature of a catalog container itself.

        Returns ``(trusted, signer, reason)``, with ``trusted=None`` whenever
        the primitives could not answer. A catalog is a detached PKCS#7
        SignedData, so the same chain and policy calls that judge an embedded
        signature judge it, and the signer comes from the same certificate.

        Measured limit, stated rather than hidden: the catalog's own content
        digest cannot be compared here, because ``CryptMsgGetParam`` reports no
        ``CMSG_CONTENT_PARAM`` for a detached message (error ``0x80091004``).
        This therefore answers "is this catalog signed by a chain this host
        trusts", and the binding to the scanned file comes from
        ``_catalog_membership``, which matches the file's live digest against
        the catalog database.
        """
        crypt32 = _get_crypt32()
        if crypt32 is None:
            return None, "", "crypt32-unavailable"
        try:
            if os.path.getsize(cat_path) > _MAX_CATALOG_FILE_BYTES:
                return None, "", "catalog-too-large"
            with open(cat_path, "rb") as fh:
                blob = fh.read()
        except OSError as exc:
            return None, "", f"catalog-unreadable-{type(exc).__name__}"
        store = msg = leaf = chain = chain_then = None
        try:
            D = ctypes.wintypes.DWORD
            VP = ctypes.c_void_p
            encoding, content_type, fmt = D(), D(), D()
            store, msg = VP(), VP()
            name_buf = ctypes.create_unicode_buffer(cat_path)
            if not crypt32.CryptQueryObject(
                    _CERT_QUERY_OBJECT_FILE, ctypes.cast(name_buf, VP),
                    _CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED,
                    _CERT_QUERY_FORMAT_FLAG_ACCEPTED, 0,
                    ctypes.byref(encoding), ctypes.byref(content_type),
                    ctypes.byref(fmt), ctypes.byref(store), ctypes.byref(msg),
                    None):
                return None, "", "catalog-not-parseable"
            leaf = _select_signer_cert(crypt32, store, blob)
            if not leaf:
                return None, "", "catalog-signer-not-identified"
            signer = _cert_display_name(crypt32, leaf)
            para = _CertChainPara()
            para.cbSize = ctypes.sizeof(para)
            auth = _AuthenticodePolicyPara()
            auth.cbSize = ctypes.sizeof(auth)
            auth.pvCryptMsg = msg
            # Stays False for the same reason as the embedded path: True makes
            # crypt32 call the SIP and CryptSIPVerifyIndirectData access-
            # violates on this host.
            auth.fVerifyIndirectData = False
            chain = VP()
            if not crypt32.CertGetCertificateChain(
                    None, leaf, None, None, ctypes.byref(para), 0, None,
                    ctypes.byref(chain)):
                return None, signer, "catalog-chain-build-failed"
            base_err = _chain_policy_error(crypt32, chain, _POLICY_OID_BASE)
            auth_err = _chain_policy_error(crypt32, chain,
                                           _POLICY_OID_AUTHENTICODE, auth)
            if base_err is None or auth_err is None:
                return None, signer, "catalog-chain-policy-call-failed"
            if base_err == 0 and auth_err == 0:
                return True, signer, "catalog-chain-trusted"
            # Same rule the embedded path already applies, and for the same
            # reason: a countersigned catalog outlives its signer certificate,
            # so judging the chain only at "now" would report a legitimately
            # catalog-signed Windows file as signature_invalid. Measured here:
            # Runlevel-Win2-Minimal-merged-Package.cat fails with 0x800B0101.
            if (base_err == _CERT_E_EXPIRED and auth_err == _CERT_E_EXPIRED
                    and any(oid in blob for oid in _COUNTERSIGNATURE_OID_DER)):
                midpoint = _chain_validity_window(crypt32, chain)
                if midpoint:
                    when = ctypes.wintypes.FILETIME()
                    when.dwLowDateTime = midpoint & 0xFFFFFFFF
                    when.dwHighDateTime = (midpoint >> 32) & 0xFFFFFFFF
                    para_then = _CertChainPara()
                    para_then.cbSize = ctypes.sizeof(para_then)
                    chain_then = VP()
                    if crypt32.CertGetCertificateChain(
                            None, leaf, ctypes.byref(when), None,
                            ctypes.byref(para_then), 0, None,
                            ctypes.byref(chain_then)):
                        if (_chain_policy_error(crypt32, chain_then,
                                                _POLICY_OID_BASE) == 0
                                and _chain_policy_error(
                                    crypt32, chain_then,
                                    _POLICY_OID_AUTHENTICODE, auth) == 0):
                            return True, signer, (
                                "catalog-chain-trusted-in-timestamped-window")
            if base_err in _TRUST_E_INVALID_CODES or \
                    auth_err in _TRUST_E_INVALID_CODES:
                code = base_err or auth_err
                return False, signer, f"catalog-chain-untrusted-0x{code:08X}"
            return None, signer, f"catalog-chain-unknown-0x{base_err or 0:08X}"
        except Exception as exc:
            return None, "", f"catalog-verifier-error-{type(exc).__name__}"
        finally:
            for chain_ctx in (chain, chain_then):
                if chain_ctx:
                    try:
                        crypt32.CertFreeCertificateChain(chain_ctx)
                    except Exception:
                        pass
            if leaf:
                try:
                    crypt32.CertFreeCertificateContext(leaf)
                except Exception:
                    pass
            if store:
                try:
                    crypt32.CertCloseStore(store, 0)
                except Exception:
                    pass
            if msg:
                try:
                    crypt32.CryptMsgClose(msg)
                except Exception:
                    pass

    def _catalog_verify_signature(path: str) -> Tuple[str, str, str]:
        """Classify an executable that carries no embedded signature.

        ``SIG_CATALOG_SIGNED`` is returned only when both links hold: the OS
        matches this file's live digest to an entry in a catalog, and that
        catalog's own certificate chain is trusted here. Every other outcome
        keeps the file suspicious - ``SIG_UNSIGNED`` when no catalog claims it,
        ``SIG_INVALID`` when the catalog that does claims it over an untrusted
        chain, and ``SIG_UNAVAILABLE`` when the question could not be answered.
        """
        catalogs = _catalog_membership(path)
        if catalogs is None:
            return SIG_UNAVAILABLE, "", "catalog-membership-unavailable"
        if not catalogs:
            return SIG_UNSIGNED, "", "no-embedded-or-catalog-signature"
        cat = catalogs[0]
        cached = _CATALOG_TRUST_CACHE.get(cat)
        if cached is None:
            if len(_CATALOG_TRUST_CACHE) >= _CATALOG_TRUST_CACHE_MAX:
                return SIG_UNAVAILABLE, "", "catalog-trust-cache-full"
            cached = _catalog_signature_state(cat)
            _CATALOG_TRUST_CACHE[cat] = cached
        trusted, signer, reason = cached
        if trusted is True:
            return SIG_CATALOG_SIGNED, signer, (
                "digest-in-catalog-chain-trusted-" + os.path.basename(cat))
        if trusted is False:
            return SIG_INVALID, signer, reason
        return SIG_UNAVAILABLE, signer, reason

    def _catalog_or_unsigned(path: str, proven_reason: str) -> Tuple[str, str, str]:
        """Ask the catalog, without losing what the container already proved.

        ``proven_reason`` is what the PE container itself reported - here, that it parses
        and its certificate directory is empty. The catalog question can only
        upgrade that to ``SIG_CATALOG_SIGNED``, or report a catalog whose chain
        is not trusted as ``SIG_INVALID``. When wintrust will not answer at all,
        which is what happens for a file too malformed for it to hash, the
        reported answer stays ``SIG_UNSIGNED`` with the catalog outcome kept in
        the reason. Both statuses are suspicious, so this changes no detection;
        it keeps the claim as close to the evidence as possible.
        """
        status, signer, reason = _catalog_verify_signature(path)
        if status in (SIG_CATALOG_SIGNED, SIG_INVALID):
            return status, signer, reason
        return SIG_UNSIGNED, signer, f"{proven_reason}-{reason}"

    def _crypt32_verify_signature(path: str) -> Tuple[str, str, str]:
        """Classify one executable without a trust provider.

        Returns ``(status, signer, reason)``. Fail-closed in both directions:
        ``SIG_VALID`` requires the digest recorded inside the signature to match
        the digest the OS computes for this exact file *and* a chain that the
        Authenticode chain policy accepts; a broken chain is
        ``SIG_INVALID``, and anything the primitives could not answer is
        ``SIG_UNAVAILABLE``.

        The content comparison is not optional. Measured on this host,
        CERT_CHAIN_POLICY_AUTHENTICODE returns success for a byte-flipped copy
        of a signed binary, because the chain policy only judges the
        certificates - trusting it alone would mark tampered malware valid.

        Scope, measured here: an *embedded* Authenticode signature is judged
        first, and a file without one is then asked whether a catalog certifies
        it. Catalog-signed system files (cmd.exe, notepad.exe) carry no embedded
        PKCS#7, so they used to report SIG_UNSIGNED while
        Get-AuthenticodeSignature reported Valid; they now report
        SIG_CATALOG_SIGNED, but only after their own live digest matched an
        entry in a catalog whose chain this host trusts. Nothing is trusted
        because of the directory it lives in or the name of its signer, and a
        file no catalog claims still reports SIG_UNSIGNED.
        """
        crypt32 = _get_crypt32()
        if crypt32 is None:
            return SIG_UNAVAILABLE, "", "crypt32-unavailable"
        store = msg = leaf = None
        chain_now = chain_then = None
        try:
            der = _pe_embedded_pkcs7(path)
            if der is None:
                return SIG_UNAVAILABLE, "", "container-unparseable"
            D = ctypes.wintypes.DWORD
            VP = ctypes.c_void_p
            encoding, content_type, fmt = D(), D(), D()
            store, msg = VP(), VP()
            name_buf = ctypes.create_unicode_buffer(path)
            if not crypt32.CryptQueryObject(
                    _CERT_QUERY_OBJECT_FILE, ctypes.cast(name_buf, VP),
                    _CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBEDDED,
                    _CERT_QUERY_FORMAT_FLAG_ACCEPTED, 0,
                    ctypes.byref(encoding), ctypes.byref(content_type),
                    ctypes.byref(fmt), ctypes.byref(store), ctypes.byref(msg),
                    None):
                if not der:
                    return _catalog_or_unsigned(path, "no-embedded-signature")
                return SIG_UNAVAILABLE, "", "signature-not-readable"
            leaf = _select_signer_cert(crypt32, store, der)
            if not leaf:
                if not der:
                    return _catalog_or_unsigned(path, "no-embedded-signature")
                return SIG_UNAVAILABLE, "", "signer-certificate-not-identified"
            signer = _cert_display_name(crypt32, leaf)

            size = D(0)
            if not crypt32.CryptMsgGetParam(msg, _CMSG_CONTENT_PARAM, 0, None,
                                            ctypes.byref(size)):
                return SIG_UNAVAILABLE, signer, "signed-content-size-failed"
            if not size.value or size.value > _MAX_SIGNED_CONTENT_BYTES:
                return SIG_UNAVAILABLE, signer, "signed-content-size-invalid"
            content_buf = ctypes.create_string_buffer(size.value)
            if not crypt32.CryptMsgGetParam(msg, _CMSG_CONTENT_PARAM, 0,
                                            content_buf, ctypes.byref(size)):
                return SIG_UNAVAILABLE, signer, "signed-content-read-failed"
            signed = _find_signed_image_digest(content_buf.raw[:size.value])
            if signed is None:
                return SIG_UNAVAILABLE, signer, "no-image-digest-in-signature"
            algo, signed_digest = signed
            on_disk = _os_image_digest(path, algo)
            if on_disk is None:
                return SIG_UNAVAILABLE, signer, f"os-image-digest-{algo}-failed"
            if on_disk != signed_digest:
                return SIG_INVALID, signer, f"digest-mismatch-{algo}"

            para = _CertChainPara()
            para.cbSize = ctypes.sizeof(para)
            # RequestedUsage is left zeroed, i.e. a NULL EKU array. Passing a
            # non-NULL array access-violates under this marshalling (measured),
            # and an access violation cannot be caught.
            auth = _AuthenticodePolicyPara()
            auth.cbSize = ctypes.sizeof(auth)
            auth.pvCryptMsg = msg
            # Must stay False: it makes crypt32 call the SIP, and
            # CryptSIPVerifyIndirectData access-violates on this host.
            auth.fVerifyIndirectData = False
            chain_now = VP()
            if not crypt32.CertGetCertificateChain(
                    None, leaf, None, None, ctypes.byref(para), 0, None,
                    ctypes.byref(chain_now)):
                return SIG_UNAVAILABLE, signer, "chain-build-failed"
            base_err = _chain_policy_error(crypt32, chain_now, _POLICY_OID_BASE)
            auth_err = _chain_policy_error(crypt32, chain_now,
                                           _POLICY_OID_AUTHENTICODE, auth)
            if base_err is None or auth_err is None:
                return SIG_UNAVAILABLE, signer, "chain-policy-call-failed"
            if base_err == 0 and auth_err == 0:
                return SIG_VALID, signer, "digest-match-chain-trusted"

            # A timestamped signature outlives its signer certificate, which is
            # what Authenticode does and what the countersignature attribute
            # proves. Re-evaluate the chain inside the window where every
            # certificate in it was valid.
            if (base_err == _CERT_E_EXPIRED and auth_err == _CERT_E_EXPIRED
                    and any(oid in der for oid in _COUNTERSIGNATURE_OID_DER)):
                midpoint = _chain_validity_window(crypt32, chain_now)
                if midpoint:
                    when = ctypes.wintypes.FILETIME()
                    when.dwLowDateTime = midpoint & 0xFFFFFFFF
                    when.dwHighDateTime = (midpoint >> 32) & 0xFFFFFFFF
                    para2 = _CertChainPara()
                    para2.cbSize = ctypes.sizeof(para2)
                    chain_then = VP()
                    if crypt32.CertGetCertificateChain(
                            None, leaf, ctypes.byref(when), None,
                            ctypes.byref(para2), 0, None,
                            ctypes.byref(chain_then)):
                        if (_chain_policy_error(crypt32, chain_then,
                                                _POLICY_OID_BASE) == 0
                                and _chain_policy_error(
                                    crypt32, chain_then,
                                    _POLICY_OID_AUTHENTICODE, auth) == 0):
                            return SIG_VALID, signer, (
                                "digest-match-timestamped-chain-trusted-in-"
                                "validity-window")

            if base_err in _TRUST_E_INVALID_CODES or auth_err in _TRUST_E_INVALID_CODES:
                code = base_err or auth_err
                return SIG_INVALID, signer, f"chain-untrusted-0x{code:08X}"
            return SIG_UNAVAILABLE, signer, (
                f"chain-policy-unknown-0x{base_err or 0:08X}")
        except Exception as exc:
            return SIG_UNAVAILABLE, "", f"verifier-error-{type(exc).__name__}"
        finally:
            # Every handle above is owned by this function; leaking one per
            # candidate would grow across scans.
            for chain_ctx in (chain_now, chain_then):
                if chain_ctx:
                    try:
                        crypt32.CertFreeCertificateChain(chain_ctx)
                    except Exception:
                        pass
            if leaf:
                try:
                    crypt32.CertFreeCertificateContext(leaf)
                except Exception:
                    pass
            if store:
                try:
                    crypt32.CertCloseStore(store, 0)
                except Exception:
                    pass
            if msg:
                try:
                    crypt32.CryptMsgClose(msg)
                except Exception:
                    pass
else:

    def _wintrust_verify(path: str) -> int:
        return -1

    def _wintrust_signer(path: str) -> str:
        return ""

    def _crypt32_verify_signature(path: str) -> Tuple[str, str, str]:
        return SIG_UNAVAILABLE, "", "not-windows"


_verifier_capability: Optional[str] = None


def signature_verifier_state() -> str:
    """Report which Authenticode path can classify signatures here.

    ``available``       WinVerifyTrust answers with real verification results.
    ``chain_fallback``  WinVerifyTrust has no provider, but the crypt32 chain +
                        image-digest fallback verified a known-signed system
                        binary, so signatures can still be classified.
    ``unavailable``     Neither path can answer, so no signature can be
                        classified on this host.
    ``unsupported``     Not Windows.

    The distinction matters: an unusable verifier must not be reported as
    "unsigned", because that would turn every staged vendor executable into
    evidence and keep the false positive alive. ``chain_fallback`` is only
    claimed when the fallback actually validates a system binary it can read -
    never on the assumption that it works.
    """
    global _verifier_capability
    if _verifier_capability is not None:
        return _verifier_capability
    if sys.platform != "win32":
        _verifier_capability = "unsupported"
        return _verifier_capability
    try:
        probe = os.path.join(
            os.environ.get("SystemRoot", r"C:\Windows"), "System32", "kernel32.dll")
        code = _wintrust_verify(probe)
        if code not in _TRUST_PROVIDER_BROKEN_CODES:
            _verifier_capability = "available"
        elif _crypt32_verify_signature(probe)[0] == SIG_VALID:
            _verifier_capability = "chain_fallback"
        else:
            _verifier_capability = "unavailable"
    except Exception:
        _verifier_capability = "unavailable"
    return _verifier_capability


_DEVICE_DRIVE_CACHE: Optional[Dict[str, str]] = None


def _device_drive_map() -> Dict[str, str]:
    """Map NT device names onto drive letters: \\Device\\HarddiskVolume3 -> C:"""
    global _DEVICE_DRIVE_CACHE
    if _DEVICE_DRIVE_CACHE is not None:
        return _DEVICE_DRIVE_CACHE

    mapping: Dict[str, str] = {}
    if sys.platform == "win32":
        try:
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.QueryDosDeviceW.restype = ctypes.c_ulong
            kernel32.QueryDosDeviceW.argtypes = [
                ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_ulong]
            for letter in "CDEFGHIJKLMNOPQRSTUVWXYZ":
                buf = ctypes.create_unicode_buffer(260)
                if kernel32.QueryDosDeviceW(f"{letter}:", buf, 260):
                    mapping[buf.value.lower().lstrip("\\")] = f"{letter}:"
        except Exception:
            mapping = {}
    _DEVICE_DRIVE_CACHE = mapping
    return mapping


def _resolve_dos_path(path: str) -> str:
    """Return a form of ``path`` the filesystem can open.

    Image paths for service processes can arrive in NT form
    (\\Device\\HarddiskVolume3\\Windows\\...). That string cannot be opened, so
    without conversion every such executable - validly signed vendor binaries
    included - would be reported as unverifiable.
    """
    if not path or "\\" not in path or os.path.isfile(path):
        return path
    parts = path.split("\\")
    if len(parts) < 4 or parts[1].lower() != "device":
        return path
    drive = _device_drive_map().get("\\".join(parts[1:3]).lower())
    if not drive:
        return path
    resolved = drive + "\\" + "\\".join(parts[3:])
    return resolved if os.path.isfile(resolved) else path


def _verify_executable_signature(path: str) -> Tuple[str, str]:
    """Classify a running executable's Authenticode state.

    Cached by path because the same vendor binary is re-verified on every scan.
    ``signature_unavailable`` means verification could not be performed at all
    (missing or unreadable file, non-Windows host, unusable trust provider, or
    an unrecognised result) so an unverifiable staged executable stays
    suspicious rather than being silently trusted.

    The crypt32 fallback is used only when ``signature_verifier_state()``
    reports ``chain_fallback``, i.e. after it has already validated a system
    binary on this host.
    """
    if not path:
        return SIG_UNAVAILABLE, ""
    resolved = _resolve_dos_path(path)
    key = resolved.lower()
    cached = _SIGNATURE_CACHE.get(key)
    if cached is not None:
        return cached

    status, signer = SIG_UNAVAILABLE, ""
    if sys.platform == "win32":
        try:
            capability = signature_verifier_state()
            if not os.path.isfile(resolved):
                status = SIG_UNAVAILABLE
            elif capability == "chain_fallback":
                status, signer, _reason = _crypt32_verify_signature(resolved)
            elif capability != "available":
                status = SIG_UNAVAILABLE
            else:
                code = _wintrust_verify(resolved)
                if code == 0:
                    status = SIG_VALID
                    signer = _wintrust_signer(resolved)
                elif code == _TRUST_E_NOSIGNATURE:
                    status = SIG_UNSIGNED
                elif code in _TRUST_E_INVALID_CODES:
                    status = SIG_INVALID
                    signer = _wintrust_signer(resolved)
                elif code in _TRUST_PROVIDER_BROKEN_CODES:
                    status = SIG_UNAVAILABLE
                else:
                    status = SIG_UNAVAILABLE
        except Exception:
            status = SIG_UNAVAILABLE

    if len(_SIGNATURE_CACHE) >= _SIGNATURE_CACHE_MAX:
        _SIGNATURE_CACHE.clear()
    _SIGNATURE_CACHE[key] = (status, signer)
    return status, signer


def _classify_path_error(err: int) -> str:
    """Map a Win32 error from an image-path query onto an ``exe_status`` class.

    ERROR_ACCESS_DENIED means the process is alive but hidden from us, which is
    the real hollowing candidate. ERROR_INVALID_PARAMETER and the file/path
    errors mean the PID no longer exists, which is a snapshot race and must
    never be counted as malicious evidence.
    """
    if err == _ERROR_ACCESS_DENIED:
        return 'access_denied'
    if err in _VANISH_ERROR_CODES:
        return 'not_found'
    return 'unknown'


def _get_fast_process_snapshot():
    """High-speed process snapshot: uses Win32 Toolhelp32 on Windows for instant ppid/threads."""
    if sys.platform == "win32":
        try:
            import ctypes, ctypes.wintypes
            class PROCESSENTRY32(ctypes.Structure):
                _fields_ = [
                    ('dwSize', ctypes.wintypes.DWORD),
                    ('cntUsage', ctypes.wintypes.DWORD),
                    ('th32ProcessID', ctypes.wintypes.DWORD),
                    ('th32DefaultHeapID', ctypes.c_size_t),
                    ('th32ModuleID', ctypes.wintypes.DWORD),
                    ('cntThreads', ctypes.wintypes.DWORD),
                    ('th32ParentProcessID', ctypes.wintypes.DWORD),
                    ('pcPriClassBase', ctypes.c_long),
                    ('dwFlags', ctypes.wintypes.DWORD),
                    ('szExeFile', ctypes.c_char * 260)
                ]
            snap = ctypes.windll.kernel32.CreateToolhelp32Snapshot(0x00000002, 0)
            entry = PROCESSENTRY32()
            entry.dwSize = ctypes.sizeof(PROCESSENTRY32)
            success = ctypes.windll.kernel32.Process32First(snap, ctypes.byref(entry))
            procs_dict = {}
            while success:
                procs_dict[entry.th32ProcessID] = {
                    'pid': entry.th32ProcessID,
                    'ppid': entry.th32ParentProcessID,
                    'num_threads': entry.cntThreads,
                    'name': entry.szExeFile.decode('ansi', errors='ignore'),
                    'exe': '',
                    # Why the image path is unavailable. 'unknown' until the
                    # query pass below assigns ok/not_found/access_denied.
                    'exe_status': 'unknown',
                    'num_handles': 0
                }
                success = ctypes.windll.kernel32.Process32Next(snap, ctypes.byref(entry))
            ctypes.windll.kernel32.CloseHandle(snap)

            # High-speed native Win32 pass for exe path and handle count (completes in ~8ms vs 700ms in psutil)
            kernel32 = ctypes.windll.kernel32
            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            buf = ctypes.create_unicode_buffer(1024)
            size = ctypes.wintypes.DWORD(1024)
            handle_cnt = ctypes.wintypes.DWORD(0)

            try:
                import psutil._pswindows as psw
                proc_exe_fn = psw.cext.proc_exe
            except Exception:
                proc_exe_fn = None

            for idx, (pid, info) in enumerate(procs_dict.items()):
                if idx % 50 == 0:
                    time.sleep(0.001)
                if pid > 4 and proc_exe_fn:
                    try:
                        info['exe'] = proc_exe_fn(pid)
                        info['exe_status'] = 'ok'
                    except (ProcessLookupError, psutil.NoSuchProcess):
                        # The PID vanished between Toolhelp enumeration and the
                        # query. A process we can no longer inspect is not
                        # evidence of injection.
                        info['exe_status'] = 'not_found'
                    except (PermissionError, psutil.AccessDenied):
                        info['exe_status'] = 'access_denied'
                    except Exception:
                        info['exe_status'] = 'unknown'
                h = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
                if h:
                    if not info.get('exe'):
                        size.value = 1024
                        if kernel32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
                            info['exe'] = buf.value
                            info['exe_status'] = 'ok'
                        else:
                            info['exe_status'] = _classify_path_error(
                                kernel32.GetLastError())
                    if kernel32.GetProcessHandleCount(h, ctypes.byref(handle_cnt)):
                        info['num_handles'] = handle_cnt.value
                    kernel32.CloseHandle(h)
                elif info.get('exe_status') != 'ok':
                    info['exe_status'] = _classify_path_error(kernel32.GetLastError())

            return [FastProcessProxy(d) for d in procs_dict.values()]
        except Exception as e:
            log.warning("Fast Win32 process snapshot fallback to psutil: %s", e)

    # Cross-platform fallback
    attrs = ["pid", "name", "exe", "ppid", "num_threads", "num_handles"] if sys.platform == "win32" else ["pid", "name", "exe", "ppid", "num_threads"]
    raw_procs = list(psutil.process_iter(attrs))
    if sys.platform != "win32":
        filtered = []
        for p in raw_procs:
            try:
                pid = p.info.get("pid", 0)
                ppid = p.info.get("ppid", 0)
                name = p.info.get("name") or ""
                if pid <= 2 or ppid == 2 or (name.startswith("[") and name.endswith("]")):
                    continue
                filtered.append(p)
            except Exception:
                pass
        return filtered
    return raw_procs


class LiveScanner:
    """Extracts the 19 behavioral features the ML model was trained on."""

    def __init__(self):
        self._scan_start_time: float = 0.0
        self._scan_duration: float = 0.0
        self._processes_scanned: int = 0
        self._errors_encountered: int = 0
        self._feature_values: Dict[str, float] = {}
        self._detection_evidence: Dict[str, List[dict]] = {}
        self._cancel_requested: bool = False

    def _record_evidence(
        self,
        feature: str,
        proc,
        *,
        reason: str = "",
        signature_status: Optional[str] = None,
        signer: Optional[str] = None,
    ) -> None:
        """Attach the process identity behind a behavioral counter to the scan.

        Without this, a WARNING that passed the evidence gate cannot be checked
        after the fact because only the aggregate count survives the scan.
        """
        try:
            bucket = self._detection_evidence.setdefault(feature, [])
            if len(bucket) >= _MAX_EVIDENCE_PER_FEATURE:
                return
            info = getattr(proc, "info", None)
            if not isinstance(info, dict):
                info = {}
            bucket.append({
                "feature": feature,
                "pid": int(info.get("pid") or 0),
                "name": str(info.get("name") or ""),
                "exe": str(info.get("exe") or ""),
                "signature_status": signature_status,
                "signer": signer or "",
                "reason": reason,
            })
        except Exception:
            self._errors_encountered += 1

    def get_detection_evidence(self) -> Dict[str, List[dict]]:
        """Per-process evidence collected for the most recent scan."""
        return {k: list(v) for k, v in self._detection_evidence.items()}

    def cancel(self) -> None:
        self._cancel_requested = True

    def scan_system(
        self,
        target_directories: Optional[List[Path]] = None,
        progress_callback: Optional[object] = None,
        cancel_checker: Optional[object] = None
    ) -> Optional[np.ndarray]:
        log.info("Starting live behavioral scan...")
        self._cancel_requested = False
        self._scan_start_time = time.time()
        self._processes_scanned = 0
        self._errors_encountered = 0
        self._feature_values = {}
        self._detection_evidence = {}
        try:
            if progress_callback:
                progress_callback("Enumerating active host processes...")

            try:
                procs = _get_fast_process_snapshot()
                self._processes_scanned = len(procs)
                log.info("Process snapshot: %d processes", len(procs))
            except Exception as e:
                log.error("Failed to enumerate processes: %s", e, exc_info=True)
                self._errors_encountered += 1
                procs = []

            if self._cancel_requested or (cancel_checker and cancel_checker()):
                log.info("Scan cancelled during process enumeration")
                return None

            alive_pids = set()
            for p in procs:
                try:
                    alive_pids.add(p.info["pid"])
                except Exception:
                    pass

            features = []
            features.append(float(len(procs)))                              # [0]
            features.append(self._count_suspicious_procs(procs))           # [1]

            if progress_callback:
                progress_callback("Analyzing filesystem behavioral entropy...")
            avg_e, max_e, high_e = self._scan_file_entropy(
                target_directories=target_directories,
                progress_callback=progress_callback,
                cancel_checker=cancel_checker
            )
            features.append(avg_e)                                          # [2]
            features.append(max_e)                                          # [3]
            features.append(high_e)                                         # [4]

            if self._cancel_requested or (cancel_checker and cancel_checker()):
                log.info("Scan cancelled after entropy analysis")
                return None

            features.append(self._count_hollow_procs(procs))               # [5]

            if progress_callback:
                progress_callback("Inspecting process cryptographic modules...")
            features.append(self._count_crypto_dll_procs(
                procs,
                progress_callback=progress_callback,
                cancel_checker=cancel_checker
            ))                                                              # [6]

            if self._cancel_requested or (cancel_checker and cancel_checker()):
                log.info("Scan cancelled after crypto module inspection")
                return None

            features.append(self._count_vssadmin_procs(procs))             # [7]
            conn_count, ext_ips = self._scan_network()
            features.append(conn_count)                                     # [8]
            features.append(ext_ips)                                        # [9]
            features.append(self._total_file_handles(procs))               # [10]
            features.append(self._registry_handle_heuristic(procs))        # [11]
            features.append(self._count_orphan_procs(procs, alive_pids))   # [12]
            features.append(self._count_powershell_procs(procs))           # [13]
            features.append(self._count_suspicious_path_procs(procs))      # [14]
            features.append(self._count_high_thread_procs(procs, 50))      # [15]
            features.append(self._count_abnormal_handle_procs(procs))      # [16]
            features.append(self._count_high_thread_procs(procs, 100))     # [17]
            features.append(self._check_defender_tampering())               # [18]

            if len(features) != 19:
                log.error("BUG: Feature count mismatch! Expected 19, got %d", len(features))
                return None

            self._feature_values = dict(zip(FEATURE_NAMES, features))
            log.info("Features extracted:")
            for name, val in self._feature_values.items():
                log.info("  %-35s = %.2f", name, val)

            self._scan_duration = time.time() - self._scan_start_time
            log.info("Live scan complete. Duration: %.2fs, Processes: %d, Errors: %d",
                     self._scan_duration, self._processes_scanned, self._errors_encountered)
            return np.array([features], dtype=np.float64)

        except Exception as e:
            log.error("Live scan failed: %s", e, exc_info=True)
            return None

    def get_scan_stats(self) -> Dict[str, object]:
        return {
            "duration": self._scan_duration,
            "processes_scanned": self._processes_scanned,
            "errors": self._errors_encountered,
            "feature_values": dict(self._feature_values),
            "detection_evidence": {
                k: list(v) for k, v in self._detection_evidence.items()
            },
            "signature_verifier_state": signature_verifier_state(),
        }

    def get_feature_availability(self) -> dict:
        return get_platform_feature_availability()

    def get_feature_names(self) -> List[str]:
        return list(FEATURE_NAMES)

    def _count_suspicious_procs(self, procs: list) -> float:
        count = 0
        from utils.platform_adapter import get_platform_adapter
        adapter = get_platform_adapter()
        for p in procs:
            try:
                name = (p.info.get("name") or "").lower()
                if adapter.is_suspicious_process_name(name):
                    count += 1
            except Exception:
                self._errors_encountered += 1
        return float(count)

    def _scan_file_entropy(
        self,
        target_directories: Optional[List[Path]] = None,
        progress_callback: Optional[object] = None,
        cancel_checker: Optional[object] = None
    ) -> Tuple[float, float, float]:
        entropies = []
        high_count = 0
        files_sampled = 0
        if target_directories:
            scan_dirs = [Path(d) for d in target_directories if Path(d).exists()]
        else:
            from utils.platform_utils import PlatformInfo
            scan_dirs = PlatformInfo().get_monitored_directories()
        
        for scan_dir in scan_dirs:
            if not scan_dir.exists() or self._cancel_requested or (cancel_checker and cancel_checker()):
                continue
            try:
                for root, dirs, files in os.walk(scan_dir):
                    if files_sampled >= ENTROPY_SAMPLE_LIMIT or self._cancel_requested or (cancel_checker and cancel_checker()):
                        break
                    # Prune common build and virtualenv noise dirs to prevent disk thrashing
                    dirs[:] = [
                        d for d in dirs
                        if d.lower() not in {
                            '.git', 'node_modules', '__pycache__', '.pytest_cache',
                            '.venv', 'venv', 'env', 'build_env', 'build', 'dist',
                            '.idea', '.vscode'
                        } and not d.startswith('.freebuff')
                    ]
                    for _ent_idx, fname in enumerate(files):
                        if files_sampled >= ENTROPY_SAMPLE_LIMIT or self._cancel_requested or (cancel_checker and cancel_checker()):
                            break
                        # Cooperative GIL yield every 20 files
                        if _ent_idx % 20 == 0:
                            time.sleep(0)
                        fpath = Path(root) / fname
                        if fpath.suffix.lower() in HIGH_ENTROPY_BENIGN_EXTENSIONS:
                            continue
                        try:
                            # Skip cloud/reparse placeholder files on Windows to prevent network recall
                            if sys.platform == "win32":
                                try:
                                    st = fpath.stat()
                                    attrs = getattr(st, "st_file_attributes", 0)
                                    if attrs & 0x00401000:
                                        continue
                                except Exception:
                                    pass

                            with open(fpath, "rb") as f:
                                data = f.read(4096)
                            if len(data) < 64:
                                continue
                            ent = _shannon_entropy(data)
                            entropies.append(ent)
                            if ent > ENTROPY_HIGH_THRESHOLD:
                                high_count += 1
                            files_sampled += 1
                        except (PermissionError, OSError, IOError):
                            pass
                        except Exception as e:
                            log.debug("Entropy error on %s: %s", fpath, e)
            except Exception as e:
                log.warning("Entropy scan failed for %s: %s", scan_dir, e)
                self._errors_encountered += 1
        if not entropies:
            log.warning("No files sampled for entropy analysis")
            return 0.0, 0.0, 0.0
        avg_e = sum(entropies) / len(entropies)
        max_e = max(entropies)
        log.info("Entropy: %d files, avg=%.2f, max=%.2f, high=%d",
                 len(entropies), avg_e, max_e, high_count)
        return avg_e, max_e, float(high_count)

    def _count_hollow_procs(self, procs: list) -> float:
        """Count live processes whose image path is unreadable: injection candidates.

        A PID that disappeared between enumeration and the path query is a
        snapshot race, not a hollowed process, and is never counted. An
        unreadable path on a process we could still open is a candidate that
        warrants review; it is not reported as proof of injection.
        """
        count = 0
        for p in procs:
            try:
                exe = p.info.get("exe")
                if exe is None or exe == "":
                    name = (p.info.get("name") or "").lower()
                    pid = p.info.get("pid", 0)
                    ppid = p.info.get("ppid", 0)
                    if name in {"system","idle","registry","smss.exe","memory compression"}:
                        continue
                    if pid <= 2 or ppid in {0, 1, 2, 4} or (name.startswith("[") and name.endswith("]")) or (name.startswith("(") and name.endswith(")")):
                        continue
                    if sys.platform != "win32":
                        if name in {"init", "init-watcher", "systemd", "dbus-daemon", "sshd", "cron", "rsyslogd"}:
                            continue
                    # Only a process we could still see but not read is a
                    # hollowing candidate. A vanished PID (snapshot race) and a
                    # successfully read path are not.
                    if p.info.get("exe_status", "unknown") not in ("access_denied", "unknown"):
                        continue
                    count += 1
                    self._record_evidence(
                        "malfind_injection_count", p,
                        reason=f"image path unreadable ({p.info.get('exe_status', 'unknown')})",
                    )
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
            except Exception:
                self._errors_encountered += 1
        return float(count)

    def _count_crypto_dll_procs(
        self,
        procs: list,
        progress_callback: Optional[object] = None,
        cancel_checker: Optional[object] = None
    ) -> float:
        count = 0
        total_p = len(procs)
        for idx, p in enumerate(procs):
            if self._cancel_requested or (cancel_checker and cancel_checker()):
                break
            # Cooperative GIL yield every 15 processes to keep main-thread event loop responsive
            if idx % 15 == 0:
                time.sleep(0.001)
            if progress_callback and (idx % 25 == 0 or idx == total_p - 1):
                progress_callback(f"Inspecting cryptographic modules ({idx+1}/{total_p})...")
            try:
                pid = p.info.get("pid", 0)
                name = (p.info.get("name") or "").lower()
                # Skip kernel, system, and protected OS processes
                if pid <= 4 or name in SYSTEM_PROTECTED_PROCS:
                    continue

                # 1. Fast Win32 Toolhelp32 module table check (<0.001s, no memory query)
                res = _fast_has_crypto_dll_win32(pid)
                if res is not None:
                    if res:
                        count += 1
                    continue

                # 2. Cross-platform / fallback to memory_maps (skipped on win32 if native snapshot failed due to access denial)
                if sys.platform != "win32":
                    maps = p.memory_maps()
                    from utils.platform_adapter import get_platform_adapter
                    adapter = get_platform_adapter()
                    for m in maps:
                        path_lower = m.path.lower() if hasattr(m, "path") else ""
                        if adapter.is_crypto_module(path_lower):
                            count += 1
                            break
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                pass
            except Exception:
                self._errors_encountered += 1
        return float(count)

    @staticmethod
    def _process_cmdline(p) -> str:
        """Best-effort command line used to disambiguate dual-use binaries."""
        try:
            if hasattr(p, "cmdline"):
                return " ".join(p.cmdline()).lower()
            pid = p.info.get("pid", 0)
            if pid > 4:
                return " ".join(psutil.Process(pid).cmdline()).lower()
        except Exception:
            pass
        return ""

    def _count_vssadmin_procs(self, procs: list) -> float:
        count = 0
        for p in procs:
            try:
                name = (p.info.get("name") or "").lower()
                if name in SHADOW_COPY_PROC_NAMES:
                    count += 1
                elif name == "cmd.exe" and any(
                    kw in self._process_cmdline(p) for kw in SHADOW_COPY_CMDLINE_KEYWORDS
                ):
                    # cmd.exe is a general-purpose shell; only a shadow-copy
                    # command is evidence, not the mere existence of a prompt.
                    count += 1
            except Exception:
                self._errors_encountered += 1
        return float(count)

    def _scan_network(self) -> Tuple[float, float]:
        try:
            conns = psutil.net_connections(kind="inet")
            total = len(conns)
            external_ips = set()
            for conn in conns:
                if conn.raddr and conn.raddr.ip:
                    if not _is_private_ip(conn.raddr.ip):
                        external_ips.add(conn.raddr.ip)
            log.info("Network: %d connections, %d external IPs", total, len(external_ips))
            return float(total), float(len(external_ips))
        except Exception as e:
            log.warning("Network scan failed: %s", e)
            self._errors_encountered += 1
            return 0.0, 0.0

    def _total_file_handles(self, procs: list) -> float:
        total = 0
        for p in procs:
            try:
                total += (p.info.get("num_handles") or 0) if sys.platform == "win32" else 0
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
            except Exception:
                self._errors_encountered += 1
        return float(total)

    def _registry_handle_heuristic(self, procs: list) -> float:
        system_procs = {"system","lsass.exe","svchost.exe","explorer.exe",
                        "csrss.exe","wininit.exe","services.exe","winlogon.exe"}
        count = 0
        for p in procs:
            try:
                name = (p.info.get("name") or "").lower()
                if name in system_procs:
                    continue
                handles = (p.info.get("num_handles") or 0) if sys.platform == "win32" else 0
                if handles > 500:
                    count += 1
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
            except Exception:
                self._errors_encountered += 1
        return float(count)

    def _count_orphan_procs(self, procs: list, alive_pids: set) -> float:
        count = 0
        for p in procs:
            try:
                ppid = p.info.get("ppid", 0)
                if ppid and ppid not in {0, 1, 2, 4} and ppid not in alive_pids:
                    name = (p.info.get("name") or "").lower()
                    if name not in {"system","registry","idle"}:
                        count += 1
            except Exception:
                self._errors_encountered += 1
        return float(count)

    def _count_powershell_procs(self, procs: list) -> float:
        count = 0
        for p in procs:
            try:
                name = (p.info.get("name") or "").lower()
                if name in {"powershell.exe","pwsh.exe"}:
                    count += 1
            except Exception:
                self._errors_encountered += 1
        return float(count)

    def _classify_signature(self, exe_path: str) -> Tuple[str, str]:
        """Resolve (signature_status, signer) for one executable path."""
        return _verify_executable_signature(exe_path)

    def _count_suspicious_path_procs(self, procs: list) -> float:
        """Count executables running from user-writable staging locations whose
        Authenticode signature is absent, untrusted, or could not be verified.

        The directory match only selects candidates. A validly signed vendor
        binary is no longer evidence of staging merely because it lives under
        ProgramData, Downloads or Temp; unsigned, tampered and unverifiable
        candidates are still counted, so detection is not weakened.
        """
        frags = ["\\temp\\","\\tmp\\","\\appdata\\local\\temp\\",
                 "\\downloads\\","\\users\\public\\","\\programdata\\",
                 "/tmp/", "/var/tmp/", "/dev/shm/", "/downloads/"]
        count = 0
        for p in procs:
            try:
                exe = (p.info.get("exe") or "").lower()
                if not exe or not any(f in exe for f in frags):
                    continue
                if any(t in exe for t in TRUSTED_PROGRAMDATA_PREFIXES):
                    continue
                status, signer = self._classify_signature(p.info.get("exe") or "")
                if status not in SIG_SUSPICIOUS_STATUSES:
                    continue
                count += 1
                self._record_evidence(
                    "unsigned_module_count", p,
                    reason=("staged path and " + status.replace("_", " ")),
                    signature_status=status,
                    signer=signer,
                )
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
            except Exception:
                self._errors_encountered += 1
        return float(count)

    def _count_high_thread_procs(self, procs: list, threshold: int) -> float:
        count = 0
        for p in procs:
            try:
                pid = p.info.get("pid", 0)
                name = (p.info.get("name") or "").lower()
                # Kernel and protected OS processes legitimately own hundreds
                # of threads; counting them treats normal Windows as anomalous.
                if pid <= 4 or name in SYSTEM_PROTECTED_PROCS:
                    continue
                threads = p.info.get("num_threads", 0) or 0
                if threads > threshold:
                    count += 1
            except Exception:
                self._errors_encountered += 1
        return float(count)

    def _count_abnormal_handle_procs(self, procs: list) -> float:
        system_procs = {"system","lsass.exe","svchost.exe"}
        count = 0
        for p in procs:
            try:
                name = (p.info.get("name") or "").lower()
                if name in system_procs:
                    continue
                handles = (p.info.get("num_handles") or 0) if sys.platform == "win32" else 0
                if handles > 2000:
                    count += 1
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
            except Exception:
                self._errors_encountered += 1
        return float(count)

    def _check_defender_tampering(self) -> float:
        from utils.platform_adapter import get_platform_adapter
        return get_platform_adapter().check_security_service_tampering()
