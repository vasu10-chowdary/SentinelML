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
import ipaddress, logging, math, os, time
import ctypes
from pathlib import Path
from typing import Dict, List, Optional, Tuple
import numpy as np
import psutil
from utils.logging_config import get_scanner_logger

FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
FILE_ATTRIBUTE_OFFLINE = 0x1000
FILE_ATTRIBUTE_RECALL_ON_OPEN = 0x040000
FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS = 0x400000
_SKIP_FILE_ATTRS = (
    FILE_ATTRIBUTE_REPARSE_POINT
    | FILE_ATTRIBUTE_OFFLINE
    | FILE_ATTRIBUTE_RECALL_ON_OPEN
    | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
)

def _is_cloud_or_reparse(path_str: str) -> bool:
    try:
        attrs = ctypes.windll.kernel32.GetFileAttributesW(path_str)
        if attrs != -1 and (attrs & _SKIP_FILE_ATTRS):
            return True
    except Exception:
        pass
    return False

log = get_scanner_logger()

FEATURE_NAMES = [
    "total_processes","suspicious_process_count","avg_entropy","max_entropy",
    "high_entropy_region_count","malfind_injection_count","crypto_dll_count",
    "cmd_vssadmin_count","network_connection_count","unique_external_ips",
    "file_handle_count","registry_handle_count","orphan_process_count",
    "powershell_process_count","unsigned_module_count","suspicious_mutex_count",
    "abnormal_privilege_count","suspicious_thread_count","defender_tampering_count",
]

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
VSSADMIN_PROCS = {"cmd.exe","vssadmin.exe","bcdedit.exe","wbadmin.exe"}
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


_LAST_YIELD_T = 0.0


def _process_yield(idx: int = 0) -> None:
    """Time-bounded GIL yield (~40 ms cadence) so GUI stays responsive without excessive timer sleeps."""
    global _LAST_YIELD_T
    mode = os.environ.get("SENTINELML_YIELD_MODE", "timed")
    if mode == "none":
        return
    if mode == "always":
        time.sleep(0.001)
        return
    if mode == "every_10":
        if idx % 10 == 0:
            time.sleep(0.001)
        return
    now = time.perf_counter()
    if now - _LAST_YIELD_T >= 0.04:
        _LAST_YIELD_T = now
        time.sleep(0.001)


class LiveScanner:
    """Extracts the 19 behavioral features the ML model was trained on."""

    def __init__(self):
        self._scan_start_time: float = 0.0
        self._scan_duration: float = 0.0
        self._processes_scanned: int = 0
        self._errors_encountered: int = 0
        self._feature_values: Dict[str, float] = {}
        self._denied_pids: set = set()
        self._attempted_pids: set = set()
        self._skipped_pids: set = set()
        self._visibility: Dict[str, object] = {
            "is_admin": False,
            "inspected": 0,
            "denied": 0,
            "skipped": 0,
            "total": 0,
            "denied_ratio": 0.0,
        }
        self._entropy_files_sampled: int = 0
        self._avg_entropy: float = 0.0
        self._max_entropy: float = 0.0
        self._high_entropy_count: int = 0
        self._net_connections: int = 0
        self._net_external_ips: int = 0
        self._defender_checked: int = 0
        self._defender_service_states: Dict[str, str] = {}
        self._defender_tampered: List[str] = []
        self._verified_vss_commands: List[Dict[str, object]] = []
        self._non_defender_temp_procs: List[Dict[str, object]] = []

    def scan_system(self, cancel_event=None, progress_callback=None) -> Optional[np.ndarray]:
        """Perform live system scan. Returns (1,19) array or None on failure."""
        log.info("Starting live behavioral scan...")
        self._scan_start_time = time.time()
        self._processes_scanned = 0
        self._errors_encountered = 0
        self._feature_values = {}
        self._denied_pids = set()
        self._attempted_pids = set()
        self._skipped_pids = set()
        self._entropy_files_sampled = 0
        self._avg_entropy = 0.0
        self._max_entropy = 0.0
        self._high_entropy_count = 0
        self._net_connections = 0
        self._net_external_ips = 0
        self._defender_checked = 0
        self._defender_service_states = {}
        self._defender_tampered = []
        self._verified_vss_commands = []
        self._non_defender_temp_procs = []
        try:
            if cancel_event and cancel_event.is_set():
                log.info("Process scan cancelled before enumeration")
                return None

            if progress_callback:
                progress_callback("Processes: enumerating system processes...")

            try:
                procs = []
                last_enum_update = 0.0
                for idx, p in enumerate(psutil.process_iter(
                    ["pid","name","exe","ppid","num_threads","num_handles"]
                )):
                    if cancel_event and cancel_event.is_set():
                        log.info("Process scan cancelled during enumeration")
                        return None
                    procs.append(p)
                    pid = p.info.get("pid") or getattr(p, "pid", None)
                    if pid is not None:
                        self._attempted_pids.add(pid)
                    _process_yield(idx)
                    now = time.time()
                    if now - last_enum_update >= 0.5:
                        last_enum_update = now
                        if progress_callback:
                            progress_callback(f"Processes: snapshotting process {idx + 1}...")
                    if len(procs) % 25 == 0:
                        from utils.scan_instrumentation import kick_watchdog
                        kick_watchdog(15)
                self._processes_scanned = len(procs)
                log.info("Process snapshot: %d processes", len(procs))
            except Exception as e:
                log.error("Failed to enumerate processes: %s", e, exc_info=True)
                self._errors_encountered += 1
                procs = []

            if cancel_event and cancel_event.is_set():
                log.info("Process scan cancelled after snapshot")
                return None

            alive_pids = set()
            for p in procs:
                try:
                    alive_pids.add(p.info["pid"])
                except Exception:
                    pass

            features = []
            features.append(float(len(procs)))                              # [0]
            if progress_callback:
                progress_callback("Processes: checking suspicious processes...")
            features.append(self._count_suspicious_procs(procs))           # [1]
            if cancel_event and cancel_event.is_set():
                return None
            if progress_callback:
                progress_callback("Processes: evaluating file entropy...")
            avg_e, max_e, high_e = self._scan_file_entropy(cancel_event, progress_callback=progress_callback)
            features.append(avg_e)                                          # [2]
            features.append(max_e)                                          # [3]
            features.append(high_e)                                         # [4]
            if cancel_event and cancel_event.is_set():
                return None
            if progress_callback:
                progress_callback("Processes: inspecting hollow processes...")
            features.append(self._count_hollow_procs(procs))               # [5]
            if progress_callback:
                progress_callback("Processes: reading memory maps...")
            features.append(self._count_crypto_dll_procs(procs, cancel_event=cancel_event, progress_callback=progress_callback)) # [6]
            if progress_callback:
                progress_callback("Processes: checking shadow copy tampering...")
            features.append(self._count_vssadmin_procs(procs))             # [7]
            if progress_callback:
                progress_callback("Processes: checking network connections...")
            conn_count, ext_ips = self._scan_network()
            features.append(conn_count)                                     # [8]
            features.append(ext_ips)                                        # [9]
            self._handle_cache: Dict[int, Optional[int]] = {}
            if progress_callback:
                progress_callback("Processes: counting file handles...")
            features.append(self._total_file_handles(procs, cancel_event=cancel_event, progress_callback=progress_callback)) # [10]
            if progress_callback:
                progress_callback("Processes: inspecting registry handles...")
            features.append(self._registry_handle_heuristic(procs, cancel_event=cancel_event, progress_callback=progress_callback)) # [11]
            if progress_callback:
                progress_callback("Processes: checking orphan processes...")
            features.append(self._count_orphan_procs(procs, alive_pids))   # [12]
            if progress_callback:
                progress_callback("Processes: checking PowerShell processes...")
            features.append(self._count_powershell_procs(procs))           # [13]
            if progress_callback:
                progress_callback("Processes: checking process paths...")
            features.append(self._count_suspicious_path_procs(procs))      # [14]
            if progress_callback:
                progress_callback("Processes: checking thread pools (50)...")
            features.append(self._count_high_thread_procs(procs, 50))      # [15]
            if progress_callback:
                progress_callback("Processes: analyzing handle distribution...")
            features.append(self._count_abnormal_handle_procs(procs, cancel_event=cancel_event, progress_callback=progress_callback)) # [16]
            if progress_callback:
                progress_callback("Processes: checking thread pools (100)...")
            features.append(self._count_high_thread_procs(procs, 100))     # [17]
            if progress_callback:
                progress_callback("Processes: checking Defender services...")
            features.append(self._check_defender_tampering())               # [18]

            # Verified command-line & execution-path checks (separated from heuristic ML proxies)
            self._collect_verified_process_observations(procs)

            if cancel_event and cancel_event.is_set():
                return None

            if len(features) != 19:
                log.error("BUG: Feature count mismatch! Expected 19, got %d", len(features))
                return None

            from utils.platform_utils import is_admin
            admin_status = is_admin()
            total_att = len(self._attempted_pids)
            denied_cnt = len(self._denied_pids)
            inspected_cnt = max(0, total_att - denied_cnt)
            denied_ratio = round(denied_cnt / total_att, 4) if total_att > 0 else 0.0

            self._visibility = {
                "is_admin": admin_status,
                "inspected": inspected_cnt,
                "denied": denied_cnt,
                "skipped": len(self._skipped_pids),
                "total": total_att,
                "denied_ratio": denied_ratio,
            }
            log.info(
                "Process visibility: admin=%s, total=%d, inspected=%d, denied=%d (%.1f%%)",
                admin_status, total_att, inspected_cnt, denied_cnt, denied_ratio * 100
            )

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
            "visibility": dict(self._visibility),
        }

    def get_visibility(self) -> Dict[str, object]:
        return dict(self._visibility)

    def get_verified_observations(self) -> Dict[str, object]:
        """Return verified live observations separated from heuristic ML proxies."""
        return {
            "entropy_sampled": self._entropy_files_sampled,
            "avg_entropy": self._avg_entropy,
            "max_entropy": self._max_entropy,
            "high_entropy_count": self._high_entropy_count,
            "network_connections": self._net_connections,
            "external_ips": self._net_external_ips,
            "defender_checked": self._defender_checked,
            "defender_service_states": dict(self._defender_service_states),
            "defender_tampered": list(self._defender_tampered),
            "verified_vss_commands": list(self._verified_vss_commands),
            "non_defender_temp_procs": list(self._non_defender_temp_procs),
        }

    def get_feature_names(self) -> List[str]:
        return list(FEATURE_NAMES)

    def _count_suspicious_procs(self, procs: list) -> float:
        count = 0
        for p in procs:
            try:
                name = (p.info.get("name") or "").lower()
                if name in SUSPICIOUS_PROC_NAMES:
                    count += 1
            except Exception:
                self._errors_encountered += 1
        return float(count)

    def _scan_file_entropy(self, cancel_event=None, progress_callback=None) -> Tuple[float, float, float]:
        entropies = []
        high_count = 0
        files_sampled = 0
        last_entropy_update = 0.0
        from utils.scan_instrumentation import kick_watchdog
        for scan_dir in ENTROPY_SCAN_DIRS:
            if cancel_event and cancel_event.is_set():
                break
            if not scan_dir.exists():
                continue
            try:
                for root, dirnames, files in os.walk(scan_dir):
                    if cancel_event and cancel_event.is_set():
                        break
                    # Prune cloud-only and reparse/junction directories to prevent recursion loops or cloud stalls
                    dirnames[:] = [d for d in dirnames if not _is_cloud_or_reparse(os.path.join(root, d))]
                    if files_sampled >= ENTROPY_SAMPLE_LIMIT:
                        break
                    for fname in files:
                        if cancel_event and cancel_event.is_set():
                            break
                        if files_sampled >= ENTROPY_SAMPLE_LIMIT:
                            break
                        p_str = os.path.join(root, fname)
                        if _is_cloud_or_reparse(p_str):
                            continue
                        fpath = Path(p_str)
                        if fpath.is_symlink() or not fpath.is_file():
                            continue
                        if fpath.suffix.lower() in HIGH_ENTROPY_BENIGN_EXTENSIONS:
                            continue
                        try:
                            t_r0 = time.time()
                            with open(p_str, "rb") as f:
                                data = f.read(4096)
                            if time.time() - t_r0 > 0.5:
                                # Skip file if read took > 500ms
                                continue
                            if len(data) < 64:
                                continue
                            ent = _shannon_entropy(data)
                            entropies.append(ent)
                            if ent > ENTROPY_HIGH_THRESHOLD:
                                high_count += 1
                            files_sampled += 1
                            now = time.time()
                            if now - last_entropy_update >= 0.5:
                                last_entropy_update = now
                                if progress_callback:
                                    progress_callback(f"Processes: sampling entropy {files_sampled}/{ENTROPY_SAMPLE_LIMIT}...")
                            if files_sampled % 25 == 0:
                                kick_watchdog(15)
                        except (PermissionError, OSError, IOError):
                            pass
                        except Exception as e:
                            log.debug("Entropy error on %s: %s", p_str, e)
            except Exception as e:
                log.warning("Entropy scan failed for %s: %s", scan_dir, e)
                self._errors_encountered += 1
        if not entropies:
            log.warning("No files sampled for entropy analysis")
            return 0.0, 0.0, 0.0
        avg_e = sum(entropies) / len(entropies)
        max_e = max(entropies)
        self._entropy_files_sampled = len(entropies)
        self._avg_entropy = avg_e
        self._max_entropy = max_e
        self._high_entropy_count = high_count
        log.info("Entropy: %d files, avg=%.2f, max=%.2f, high=%d",
                 len(entropies), avg_e, max_e, high_count)
        return avg_e, max_e, float(high_count)

    def _count_hollow_procs(self, procs: list) -> float:
        count = 0
        for p in procs:
            try:
                exe = p.info.get("exe")
                if exe is None or exe == "":
                    name = (p.info.get("name") or "").lower()
                    if name not in {"system","idle","registry","smss.exe","memory compression"}:
                        count += 1
            except psutil.AccessDenied:
                pid = p.info.get("pid") or getattr(p, "pid", None)
                if pid:
                    self._denied_pids.add(pid)
            except psutil.NoSuchProcess:
                pass
            except Exception:
                self._errors_encountered += 1
        return float(count)

    def _count_crypto_dll_procs(self, procs: list, cancel_event=None, progress_callback=None) -> float:
        count = 0
        total_p = len(procs)
        last_update = 0.0
        from utils.scan_instrumentation import kick_watchdog
        for idx, p in enumerate(procs):
            if cancel_event and cancel_event.is_set():
                return float(count)
            now = time.time()
            if now - last_update >= 0.5:
                last_update = now
                if progress_callback:
                    progress_callback(f"Processes: reading memory maps {idx + 1}/{total_p}")
            if idx % 25 == 0:
                kick_watchdog(15)
            try:
                maps = p.memory_maps()
                for m in maps:
                    path_lower = m.path.lower() if hasattr(m, "path") else ""
                    fname = Path(path_lower).name
                    if fname in CRYPTO_DLLS:
                        count += 1
                        break
            except psutil.AccessDenied:
                pid = p.info.get("pid") or getattr(p, "pid", None)
                if pid:
                    self._denied_pids.add(pid)
            except (psutil.NoSuchProcess, psutil.ZombieProcess):
                pass
            except Exception:
                pid = p.info.get("pid") or getattr(p, "pid", None)
                if pid:
                    self._skipped_pids.add(pid)
                self._errors_encountered += 1
            # Tiny yield to prevent GIL starvation of main UI thread
            _process_yield(idx)
        return float(count)

    def _count_vssadmin_procs(self, procs: list) -> float:
        count = 0
        for p in procs:
            try:
                name = (p.info.get("name") or "").lower()
                if name in VSSADMIN_PROCS:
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
            self._net_connections = total
            self._net_external_ips = len(external_ips)
            log.info("Network: %d connections, %d external IPs", total, len(external_ips))
            return float(total), float(len(external_ips))
        except Exception as e:
            log.warning("Network scan failed: %s", e)
            self._errors_encountered += 1
            return 0.0, 0.0

    def _get_process_handles(self, p) -> Optional[int]:
        """Return handle count once per process (reusing process_iter snapshot when present)."""
        pid = p.info.get("pid") or getattr(p, "pid", None)
        cache = getattr(self, "_handle_cache", None)
        if cache is not None and pid in cache:
            return cache[pid]

        handles = p.info.get("num_handles")
        if handles is not None:
            val = int(handles)
            if cache is not None and pid is not None:
                cache[pid] = val
            return val

        try:
            val = int(p.num_handles())
            if cache is not None and pid is not None:
                cache[pid] = val
            return val
        except psutil.AccessDenied:
            if pid:
                self._denied_pids.add(pid)
            if cache is not None and pid is not None:
                cache[pid] = None
            return None
        except psutil.NoSuchProcess:
            if cache is not None and pid is not None:
                cache[pid] = None
            return None
        except Exception:
            if pid:
                self._skipped_pids.add(pid)
            self._errors_encountered += 1
            if cache is not None and pid is not None:
                cache[pid] = None
            return None

    def _total_file_handles(self, procs: list, cancel_event=None, progress_callback=None) -> float:
        total = 0
        total_p = len(procs)
        last_update = 0.0
        from utils.scan_instrumentation import kick_watchdog
        for idx, p in enumerate(procs):
            if cancel_event and cancel_event.is_set():
                return float(total)
            now = time.time()
            if now - last_update >= 0.5:
                last_update = now
                if progress_callback:
                    progress_callback(f"Processes: counting file handles {idx + 1}/{total_p}")
            if idx % 25 == 0:
                kick_watchdog(15)
            h = self._get_process_handles(p)
            if h is not None:
                total += h
            # Tiny yield when querying uncached handles
            if p.info.get("num_handles") is None:
                _process_yield(idx)
        return float(total)

    def _registry_handle_heuristic(self, procs: list, cancel_event=None, progress_callback=None) -> float:
        system_procs = {"system","lsass.exe","svchost.exe","explorer.exe",
                        "csrss.exe","wininit.exe","services.exe","winlogon.exe"}
        count = 0
        total_p = len(procs)
        last_update = 0.0
        for idx, p in enumerate(procs):
            if cancel_event and cancel_event.is_set():
                return float(count)
            now = time.time()
            if now - last_update >= 0.5:
                last_update = now
                if progress_callback:
                    progress_callback(f"Processes: inspecting registry handles {idx + 1}/{total_p}")
            try:
                name = (p.info.get("name") or "").lower()
                if name in system_procs:
                    continue
                h = self._get_process_handles(p)
                if h is not None and h > 500:
                    count += 1
            except Exception:
                self._errors_encountered += 1
        return float(count)

    def _count_orphan_procs(self, procs: list, alive_pids: set) -> float:
        count = 0
        for p in procs:
            try:
                ppid = p.info.get("ppid", 0)
                if ppid and ppid not in {0, 4} and ppid not in alive_pids:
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

    def _count_suspicious_path_procs(self, procs: list) -> float:
        frags = ["\\temp\\","\\tmp\\","\\appdata\\local\\temp\\",
                 "\\downloads\\","\\users\\public\\","\\programdata\\"]
        count = 0
        for p in procs:
            try:
                exe = (p.info.get("exe") or "").lower()
                if exe and any(f in exe for f in frags):
                    count += 1
            except psutil.AccessDenied:
                pid = p.info.get("pid") or getattr(p, "pid", None)
                if pid:
                    self._denied_pids.add(pid)
            except psutil.NoSuchProcess:
                pass
            except Exception:
                self._errors_encountered += 1
        return float(count)

    def _count_high_thread_procs(self, procs: list, threshold: int) -> float:
        count = 0
        for p in procs:
            try:
                threads = p.info.get("num_threads", 0) or 0
                if threads > threshold:
                    count += 1
            except Exception:
                self._errors_encountered += 1
        return float(count)

    def _count_abnormal_handle_procs(self, procs: list, cancel_event=None, progress_callback=None) -> float:
        system_procs = {"system","lsass.exe","svchost.exe"}
        count = 0
        total_p = len(procs)
        last_update = 0.0
        for idx, p in enumerate(procs):
            if cancel_event and cancel_event.is_set():
                return float(count)
            now = time.time()
            if now - last_update >= 0.5:
                last_update = now
                if progress_callback:
                    progress_callback(f"Processes: analyzing handle distribution {idx + 1}/{total_p}")
            try:
                name = (p.info.get("name") or "").lower()
                if name in system_procs:
                    continue
                h = self._get_process_handles(p)
                if h is not None and h > 2000:
                    count += 1
            except Exception:
                self._errors_encountered += 1
        return float(count)

    def _check_defender_tampering(self) -> float:
        count = 0
        self._defender_checked = 0
        self._defender_service_states = {}
        self._defender_tampered = []
        try:
            for service_name in DEFENDER_SERVICES:
                try:
                    svc = psutil.win_service_get(service_name)
                    status = svc.status()
                    self._defender_checked += 1
                    self._defender_service_states[service_name] = str(status)
                    if status not in ("running", "start_pending"):
                        log.warning("Security service '%s' NOT running: %s", service_name, status)
                        self._defender_tampered.append(f"{service_name}={status}")
                        count += 1
                except psutil.NoSuchProcess:
                    self._defender_checked += 1
                    self._defender_service_states[service_name] = "not_found"
                    self._defender_tampered.append(f"{service_name}=not_found")
                    log.warning("Security service '%s' not found", service_name)
                    count += 1
                except Exception:
                    pass
        except Exception as e:
            log.debug("Defender check unavailable: %s", e)
        return float(count)

    def _collect_verified_process_observations(self, procs: list) -> None:
        """Inspect command lines of candidate admin/shell tools and filter trusted Defender paths."""
        lolbin_tools = {
            "vssadmin.exe", "bcdedit.exe", "wbadmin.exe", "cipher.exe",
            "wmic.exe", "wevtutil.exe", "cmd.exe", "powershell.exe", "pwsh.exe",
        }
        destructive_patterns = (
            "delete shadows",
            "shadowcopy delete",
            "resize shadowstorage",
            "recoveryenabled no",
            "bootstatuspolicy ignoreallfailures",
            "wbadmin delete",
            "cipher /w",
            "wevtutil cl",
            "add-mppreference -exclusion",
        )
        untrusted_path_frags = ("\\appdata\\local\\temp\\", "\\temp\\", "\\tmp\\", "\\users\\public\\")
        vss_verified = []
        temp_verified = []

        for p in procs:
            try:
                name = (p.info.get("name") or "").lower()
                exe = (p.info.get("exe") or "").lower()
                pid = p.info.get("pid")

                if exe:
                    # Exclude Microsoft Defender platform binaries in ProgramData
                    if "\\programdata\\microsoft\\windows defender\\" not in exe:
                        if any(frag in exe for frag in untrusted_path_frags):
                            temp_verified.append({"pid": pid, "name": p.info.get("name"), "exe": p.info.get("exe")})

                if name in lolbin_tools:
                    try:
                        cmdline_parts = p.cmdline()
                        cmd_str = " ".join(cmdline_parts) if cmdline_parts else ""
                        cmd_low = cmd_str.lower()
                        if any(pat in cmd_low for pat in destructive_patterns):
                            vss_verified.append({
                                "pid": pid,
                                "name": p.info.get("name"),
                                "cmdline": cmd_str[:220],
                            })
                    except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess):
                        pass
            except Exception:
                pass

        self._verified_vss_commands = vss_verified
        self._non_defender_temp_procs = temp_verified
