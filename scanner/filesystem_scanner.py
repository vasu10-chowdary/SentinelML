"""
SentinelML V2 — Filesystem Scanner
====================================
Real filesystem scanning with progress tracking and permission handling.

CRITICAL RULES:
- Actually enumerate files and directories
- Handle permissions safely (no crashes on AccessDenied)
- Track what was scanned and what was skipped
- Support cancellation
- Provide real-time progress
- Never fake scan results
"""

import os
import time
import logging
from pathlib import Path
from typing import List, Dict, Optional, Callable, Tuple
from dataclasses import dataclass, field

log = logging.getLogger("sentinel.scanner.filesystem")

_RANSOM_EXTENSIONS = frozenset({
    '.encrypted', '.locked', '.crypto', '.crypt',
    '.locky', '.cerber', '.zepto', '.osiris',
})
_ORDINARY_EXEC_EXTENSIONS = frozenset({
    '.exe', '.scr', '.vbs', '.bat', '.cmd', '.ps1',
})
_RANSOM_NOTE_KEYWORDS = (
    'readme', 'decrypt', 'restore', 'recovery',
    'locked', 'encrypted', 'ransom',
)


@dataclass
class ScanStats:
    """Statistics from filesystem scan."""
    files_inspected: int = 0
    directories_inspected: int = 0
    files_skipped: int = 0
    access_denied: int = 0
    errors: int = 0
    total_size_bytes: int = 0
    suspicious_files: List[str] = field(default_factory=list)
    ransomware_ext_files: List[Tuple[str, float]] = field(default_factory=list)
    ransom_note_files: List[str] = field(default_factory=list)
    ordinary_script_exe_count: int = 0
    elapsed_seconds: float = 0.0
    cancelled: bool = False
    current_path: str = ""


class FilesystemScanner:
    """
    Real filesystem scanner with progress tracking.
    
    Responsibilities:
    - Directory traversal
    - File enumeration
    - Permission handling
    - Progress tracking
    - Cancellation support
    """
    
    def __init__(self):
        self._cancel_requested = False
        self._stats = ScanStats()
        self._progress_callback: Optional[Callable[[ScanStats], None]] = None
        self._scan_start_time = 0.0
        self._last_progress_time = 0.0
        self._last_yield_time = 0.0
    
    def scan_paths(self, 
                   paths: List[Path],
                   progress_callback: Optional[Callable[[ScanStats], None]] = None,
                   max_depth: int = 10,
                   cancel_event=None) -> ScanStats:
        """
        Scan specified paths for files and directories.
        
        Args:
            paths: List of paths to scan
            progress_callback: Called periodically with scan progress
            max_depth: Maximum directory depth (safety limit)
            cancel_event: Optional threading.Event to signal cancellation
        
        Returns:
            ScanStats with results
        """
        log.info("Starting filesystem scan: %d paths", len(paths))
        
        self._cancel_requested = False
        self._stats = ScanStats()
        self._progress_callback = progress_callback
        self._scan_start_time = time.time()
        
        try:
            for path in paths:
                if self._cancel_requested or (cancel_event and cancel_event.is_set()):
                    log.info("Scan cancelled by user")
                    self._stats.cancelled = True
                    break
                
                if not path.exists():
                    log.warning("Path does not exist: %s", path)
                    self._stats.errors += 1
                    continue
                
                if path.is_file():
                    self._scan_file(path)
                elif path.is_dir():
                    self._scan_directory(path, current_depth=0, max_depth=max_depth, cancel_event=cancel_event)
            
            self._stats.elapsed_seconds = time.time() - self._scan_start_time
            
            log.info(
                "Filesystem scan complete. Files: %d, Dirs: %d, Skipped: %d, Access Denied: %d, Time: %.2fs",
                self._stats.files_inspected,
                self._stats.directories_inspected,
                self._stats.files_skipped,
                self._stats.access_denied,
                self._stats.elapsed_seconds
            )
            
            return self._stats
            
        except Exception as e:
            log.error("Filesystem scan failed: %s", e, exc_info=True)
            self._stats.errors += 1
            self._stats.elapsed_seconds = time.time() - self._scan_start_time
            return self._stats
    
    def _scan_directory(self, directory: Path, current_depth: int, max_depth: int, cancel_event=None) -> None:
        """
        Recursively scan a directory.
        
        Args:
            directory: Directory to scan
            current_depth: Current recursion depth
            max_depth: Maximum depth limit
            cancel_event: Optional threading.Event for cancellation
        """
        if current_depth >= max_depth:
            log.debug("Max depth reached: %s", directory)
            return
        
        if self._cancel_requested or (cancel_event and cancel_event.is_set()):
            self._stats.cancelled = True
            return

        # Skip reparse points and junctions to avoid recursion loops
        if current_depth > 0:
            try:
                if directory.is_symlink():
                    self._stats.files_skipped += 1
                    return
                import ctypes
                attrs = ctypes.windll.kernel32.GetFileAttributesW(str(directory))
                if attrs != -1 and (attrs & 0x0400):  # FILE_ATTRIBUTE_REPARSE_POINT
                    self._stats.files_skipped += 1
                    return
            except Exception:
                pass
        
        try:
            self._stats.directories_inspected += 1
            dir_str = str(directory)
            self._stats.current_path = dir_str

            # Rate-limit progress updates (at most 4 times per second)
            now = time.time()
            if now - self._last_progress_time >= 0.25:
                self._last_progress_time = now
                self._update_progress()

            # Use os.scandir so Windows DirEntry reuses FindFirstFile/FindNextFile metadata
            try:
                with os.scandir(dir_str) as it:
                    entries = list(it)
            except PermissionError:
                log.debug("Access denied: %s", directory)
                self._stats.access_denied += 1
                return
            except OSError as e:
                log.debug("OS error accessing %s: %s", directory, e)
                self._stats.errors += 1
                return

            now_ts = time.time()
            for entry in entries:
                if self._cancel_requested or (cancel_event and cancel_event.is_set()):
                    self._stats.cancelled = True
                    return

                try:
                    if entry.is_file(follow_symlinks=False):
                        self._scan_direntry_file(entry, now_ts)
                    elif entry.is_dir(follow_symlinks=False):
                        # Skip reparse points / junctions quickly via attributes
                        is_reparse = False
                        try:
                            import ctypes
                            attrs = ctypes.windll.kernel32.GetFileAttributesW(entry.path)
                            if attrs != -1 and (attrs & 0x0400):
                                is_reparse = True
                        except Exception:
                            pass
                        if is_reparse:
                            self._stats.files_skipped += 1
                        else:
                            self._scan_directory(Path(entry.path), current_depth + 1, max_depth, cancel_event=cancel_event)
                    else:
                        self._stats.files_skipped += 1
                except PermissionError:
                    self._stats.access_denied += 1
                except OSError:
                    self._stats.errors += 1

        except Exception as e:
            log.warning("Error scanning directory %s: %s", directory, e)
            self._stats.errors += 1

    def _scan_direntry_file(self, entry, now_ts: float) -> None:
        """Inspect a file using os.DirEntry cached Win32 attributes."""
        try:
            self._stats.files_inspected += 1
            self._stats.current_path = entry.path

            if self._stats.files_inspected % 100 == 0:
                now_p = time.perf_counter()
                if now_p - getattr(self, "_last_yield_time", 0.0) >= 0.04:
                    self._last_yield_time = now_p
                    time.sleep(0.001)
                now = time.time()
                if now - self._last_progress_time >= 0.25:
                    self._last_progress_time = now
                    self._update_progress()

            try:
                file_stat = entry.stat(follow_symlinks=False)
                self._stats.total_size_bytes += file_stat.st_size
                self._classify_file_observation(entry.name, entry.path, file_stat, now_ts)
            except PermissionError:
                self._stats.access_denied += 1
            except OSError:
                self._stats.errors += 1
        except Exception as e:
            log.debug("Error inspecting file %s: %s", entry.path, e)
            self._stats.errors += 1

    def _classify_file_observation(self, name: str, full_path: str, file_stat, current_time: float) -> None:
        """Record separated verified ransomware indicators vs routine user binaries."""
        try:
            _, ext = os.path.splitext(name)
            ext_lower = ext.lower()
            is_user_dir = ('Users' in full_path or 'Documents' in full_path)

            is_ransom_ext = is_user_dir and (ext_lower in _RANSOM_EXTENSIONS)
            is_ordinary_bin = is_user_dir and (ext_lower in _ORDINARY_EXEC_EXTENSIONS)

            is_recent_note = False
            if current_time - file_stat.st_mtime < 3600 and not is_ordinary_bin:
                name_lower = name.lower()
                if any(kw in name_lower for kw in _RANSOM_NOTE_KEYWORDS):
                    is_recent_note = True

            if is_ransom_ext:
                self._stats.ransomware_ext_files.append((full_path, float(file_stat.st_mtime)))
                self._stats.suspicious_files.append(full_path)
            elif is_recent_note:
                self._stats.ransom_note_files.append(full_path)
                self._stats.suspicious_files.append(full_path)
            elif is_ordinary_bin:
                self._stats.ordinary_script_exe_count += 1
                self._stats.suspicious_files.append(full_path)
        except Exception:
            pass

    def get_observations(self) -> Dict[str, object]:
        """Return separated filesystem observations (verified vs routine inventory)."""
        return {
            "ransomware_ext_files": list(self._stats.ransomware_ext_files),
            "ransom_note_files": list(self._stats.ransom_note_files),
            "ordinary_script_exe_count": int(self._stats.ordinary_script_exe_count),
        }

    @staticmethod
    def _check_file_suspicious_fast(name: str, full_path: str, file_stat, current_time: float) -> bool:
        try:
            suspicious_extensions = {
                '.encrypted', '.locked', '.crypto', '.crypt',
                '.locky', '.cerber', '.zepto', '.osiris',
                '.exe', '.scr', '.vbs', '.bat', '.cmd', '.ps1'
            }
            _, ext = os.path.splitext(name)
            if ext.lower() in suspicious_extensions:
                if 'Users' in full_path or 'Documents' in full_path:
                    return True

            if current_time - file_stat.st_mtime < 3600:
                name_lower = name.lower()
                for kw in ('readme', 'decrypt', 'restore', 'recovery', 'locked', 'encrypted', 'ransom'):
                    if kw in name_lower:
                        return True
            return False
        except Exception:
            return False
    
    def _scan_file(self, file_path: Path) -> None:
        """
        Inspect a single file.
        
        Args:
            file_path: File to inspect
        """
        try:
            self._stats.files_inspected += 1
            self._stats.current_path = str(file_path)
            
            # Rate-limit progress updates (at most 4 times per second)
            now = time.time()
            if now - self._last_progress_time >= 0.25:
                self._last_progress_time = now
                self._update_progress()
            
            # Get file stats (metadata only, don't read content)
            try:
                file_stat = file_path.stat()
                self._stats.total_size_bytes += file_stat.st_size
                
                # Check for suspicious indicators (separated verified vs routine binaries)
                self._classify_file_observation(file_path.name, str(file_path), file_stat, now)
                    
            except PermissionError:
                self._stats.access_denied += 1
            except OSError:
                self._stats.errors += 1
                
        except Exception as e:
            log.debug("Error inspecting file %s: %s", file_path, e)
            self._stats.errors += 1
    
    def _check_file_suspicious(self, file_path: Path, file_stat) -> bool:
        """
        Check if file exhibits suspicious characteristics.
        
        This is basic heuristic checking, NOT ML-based classification.
        
        Args:
            file_path: Path to file
            file_stat: File stat object
        
        Returns:
            True if file appears suspicious
        """
        try:
            # Check for suspicious extensions (common ransomware indicators)
            suspicious_extensions = [
                '.encrypted', '.locked', '.crypto', '.crypt',
                '.locky', '.cerber', '.zepto', '.osiris',
                '.exe', '.scr', '.vbs', '.bat', '.cmd', '.ps1'
            ]
            
            ext = file_path.suffix.lower()
            if ext in suspicious_extensions:
                # Only mark executables/scripts in user directories as suspicious
                if 'Users' in str(file_path) or 'Documents' in str(file_path):
                    return True
            
            # Check for recently modified files (within last hour)
            current_time = time.time()
            if current_time - file_stat.st_mtime < 3600:  # 1 hour
                # Check if filename suggests ransomware (READ_ME, DECRYPT, etc.)
                name_lower = file_path.name.lower()
                suspicious_keywords = [
                    'readme', 'decrypt', 'restore', 'recovery',
                    'locked', 'encrypted', 'ransom'
                ]
                if any(keyword in name_lower for keyword in suspicious_keywords):
                    return True
            
            return False
            
        except Exception:
            return False
    
    def _update_progress(self) -> None:
        """Update progress callback if set."""
        from utils.scan_instrumentation import kick_watchdog
        kick_watchdog(15)
        if self._progress_callback:
            try:
                self._stats.elapsed_seconds = time.time() - self._scan_start_time
                self._progress_callback(self._stats)
            except Exception as e:
                log.warning("Progress callback failed: %s", e)
    
    def cancel(self) -> None:
        """Request scan cancellation."""
        log.info("Cancellation requested")
        self._cancel_requested = True
    
    def is_scanning(self) -> bool:
        """Check if scan is currently running."""
        return self._scan_start_time > 0 and self._stats.elapsed_seconds == 0


# ── Testing ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    from utils.logging_config import setup_logging
    
    setup_logging()
    
    print("SentinelML V2 — Filesystem Scanner Test")
    print("="*70)
    
    # Test on Documents folder
    scanner = FilesystemScanner()
    test_path = Path.home() / "Documents"
    
    if test_path.exists():
        print(f"\nScanning: {test_path}")
        
        def progress(stats: ScanStats):
            print(f"\rFiles: {stats.files_inspected}, Dirs: {stats.directories_inspected}", end="")
        
        stats = scanner.scan_paths([test_path], progress_callback=progress, max_depth=3)
        
        print(f"\n\n[OK] Scan Complete!")
        print(f"   Files inspected: {stats.files_inspected}")
        print(f"   Directories: {stats.directories_inspected}")
        print(f"   Skipped: {stats.files_skipped}")
        print(f"   Access denied: {stats.access_denied}")
        print(f"   Errors: {stats.errors}")
        print(f"   Total size: {stats.total_size_bytes / (1024**3):.2f} GB")
        print(f"   Suspicious files: {len(stats.suspicious_files)}")
        print(f"   Elapsed: {stats.elapsed_seconds:.2f}s")
        
        if stats.suspicious_files:
            print(f"\n   Suspicious files found:")
            for f in stats.suspicious_files[:10]:  # Show first 10
                print(f"      - {f}")
    else:
        print(f"\n✗ Test path not found: {test_path}")
