#!/usr/bin/env python3
# Runtime cache and patch engine ported from Warframe-Patch-Repair (e571893).
# Older target builds may reference CDN assets that are no longer available and return 404.
from __future__ import annotations

import base64
import bisect
import copy
import ctypes
import errno
import hashlib
import json
import mmap
import ntpath
import os
import re
import shutil
import struct
import sys
import tempfile
import threading
import time
import urllib.parse
from collections import Counter, defaultdict, deque
from concurrent.futures import FIRST_COMPLETED, CancelledError, ThreadPoolExecutor, wait
from contextlib import contextmanager
from dataclasses import dataclass
from importlib.metadata import PackageNotFoundError, version as package_version
from itertools import groupby
from pathlib import Path, PurePosixPath
from typing import BinaryIO, Iterable

try:
    import google_crc32c as _google_crc32c  # type: ignore
except (ImportError, OSError):
    _google_crc32c = None

try:
    import pycurl as _pycurl  # type: ignore
except (ImportError, OSError):
    _pycurl = None

CDN_BASE = "https://content.warframe.com/"
H_CACHE_ORIGIN_BASE = "https://origin.warframe.com/origin/00000000/0/"
H_CACHE_SENTINEL_HASH = "---------------------w"
HTTP_TIMEOUT = 30
HTTP_ATTEMPTS = 3
HTTP_MAX_REDIRECTS = 5
H_CACHE_MAX_RESPONSE_BYTES = 16 * 1024 * 1024
_HTTP_STATUS_LINE_RE = re.compile(br"^HTTP/\S+\s+(\d{3})(?:\s|$)")
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/151.0.0.0 Safari/537.36"
)

# The full release archive bundles the exact Oodle runtime used by Patch Repair. Keep its pinned identity so a damaged or replaced
# DLL fails explicitly instead of producing misleading decompression errors.
OODLE_DLL_NAME = "oo2core_9.dll"
OODLE_X64_SHA256 = "19452ae1abae65e1305d3818354d4fae7b1200294322f0d9c6d5ddeb7bd9f978"
OODLE_X64_SIZE = 582656
SUPPORTED_MANIFEST_VERSION = 14
MANIFEST_INFO_SIZE_MASK = 0x1FFFFFFF
DOWNLOAD_SPEED_WINDOW_SECONDS = 8.0
DOWNLOAD_ETA_MIN_SAMPLE_SECONDS = 1.0
from common import TOOL_DIR, display_path_text, is_windows_reserved_device_name, validate_windows_path_component

DEFAULT_TYPE_CACHE = TOOL_DIR / "TypeCache"
MAX_DOWNLOAD_WORKERS = 1024

def _default_worker_count() -> int:
    return min(MAX_DOWNLOAD_WORKERS, os.cpu_count() or 1)

DEFAULT_DOWNLOAD_WORKERS = _default_worker_count()
VERIFY_PROGRESS_MIN_BYTES = 16 * 1024 * 1024
DISK_LOW_WARNING_BYTES = 1 * 1024 * 1024 * 1024
DISK_SAFETY_HEADROOM_BYTES = 64 * 1024 * 1024
DISK_WAIT_INTERVAL_SECONDS = 0.5
_WINDOWS_MAX_COMPONENT_UTF16 = 255
_WINDOWS_MAX_PATH_UTF16 = 32760
_LOW_DISK_WARNED: set[str] = set()
_CURL_LOCAL = threading.local()
_WORKER_CONTEXT = threading.local()
_DISK_WARN_LOCK = threading.Lock()

ANSI_GREEN = "\x1b[92m"
ANSI_YELLOW = "\x1b[93m"
ANSI_RED = "\x1b[91m"
ANSI_CYAN = "\x1b[36m"
ANSI_RESET = "\x1b[0m"
ENABLE_PROCESSED_OUTPUT = 0x0001
ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004
_COLOR_SUPPORT: dict[int, bool] = {}
_CONSOLE_LOCK = threading.RLock()

ManifestAssetKey = tuple[str, str, str]
ManifestRepairResult = tuple[str, str | None, str | None, int | None]

def _enable_console_colors(stream) -> bool:
    # Check the live stream first: short-lived redirected StringIO streams can
    # reuse an id previously cached for a TTY (notably during unit tests).
    if not getattr(stream, "isatty", lambda: False)() or os.environ.get("NO_COLOR") is not None:
        return False
    key = id(stream)
    cached = _COLOR_SUPPORT.get(key)
    if cached is not None:
        return cached
    if os.name != "nt":
        _COLOR_SUPPORT[key] = True
        return True

    try:
        import msvcrt

        handle = ctypes.c_void_p(msvcrt.get_osfhandle(stream.fileno()))
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        mode = ctypes.c_uint32()
        flags = ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            supported = False
        elif mode.value & flags == flags:
            supported = True
        else:
            supported = bool(kernel32.SetConsoleMode(handle, mode.value | flags))
    except (AttributeError, OSError, ValueError):
        supported = False

    _COLOR_SUPPORT[key] = supported
    return supported

def _color(text: str, ansi: str, stream) -> str:
    if not _enable_console_colors(stream):
        return text
    return f"{ansi}{text}{ANSI_RESET}"

def _single_line_console_text(value: object) -> str:
    """Keep externally supplied error/status text on one console row."""
    return re.sub(r"[\x00-\x1F\x7F]+", " ", display_path_text(value)).strip()

def print_error(message: str, *, file=None) -> None:
    stream = file or sys.stderr
    message = _single_line_console_text(message)
    print(f"{_color('ERROR:', ANSI_RED, stream)} {message}", file=stream)

def print_warning(message: str, *, prefix: str | None = None, file=None) -> None:
    stream = file or sys.stdout
    message = _single_line_console_text(message)
    warning = _color("WARNING:", ANSI_YELLOW, stream)
    with _CONSOLE_LOCK:
        if prefix:
            print(f"{prefix} {warning} {message}", file=stream)
        else:
            print(f"{warning} {message}", file=stream)

def print_retry(attempt: int, message: str, display_name: str) -> None:
    token = _color("[Retry]", ANSI_YELLOW, sys.stdout)
    message = _single_line_console_text(message)
    display_name = _single_line_console_text(display_name)
    with _CONSOLE_LOCK:
        print(f"{token} {attempt}/{HTTP_ATTEMPTS} | {message} | {display_name}")

def _http_status_color(status: int) -> str | None:
    if 200 <= status < 300 and status != 206:
        return ANSI_GREEN
    if status == 206 or 300 <= status < 400:
        return ANSI_YELLOW
    if 400 <= status < 600:
        return ANSI_RED
    return None

def http_status_label(status: int) -> str:
    color = _http_status_color(status)
    token = str(status) if color is None else _color(str(status), color, sys.stdout)
    return f"[{token}]"

def _format_bytes(value: int) -> str:
    size = float(max(0, value))
    units = ("B", "KiB", "MiB", "GiB", "TiB", "PiB")
    for unit in units:
        if size < 1024.0 or unit == units[-1]:
            if unit == "B":
                return f"{int(size)} {unit}"
            return f"{size:.1f} {unit}"
        size /= 1024.0

def _format_duration(seconds: float) -> str:
    total = max(0, int(seconds + 0.5))
    hours, remainder = divmod(total, 3600)
    minutes, secs = divmod(remainder, 60)
    if hours:
        return f"{hours}h {minutes:02d}m"
    if minutes:
        return f"{minutes}m {secs:02d}s"
    return f"{secs}s"

def _plural(count: int, singular: str, plural: str | None = None) -> str:
    return singular if count == 1 else (plural or f"{singular}s")

def _utf16_units(value: str) -> int:
    return len(value.encode("utf-16-le")) // 2

def _extended_windows_path(absolute: str) -> str:
    """Convert a normalized absolute drive or UNC path to Win32 extended form."""
    if absolute.startswith("\\\\?\\"):
        return absolute
    absolute = ntpath.normpath(absolute)
    if absolute.startswith("\\\\.\\"):
        raise RepairError("Windows device paths are not supported.")
    drive, tail = ntpath.splitdrive(absolute)
    if not drive or (not drive.startswith("\\\\") and not tail.startswith("\\")):
        raise RepairError(f"Expected an absolute Windows filesystem path: {absolute}")
    if absolute.startswith("\\\\"):
        return "\\\\?\\UNC\\" + absolute[2:]
    return "\\\\?\\" + absolute

def _display_path(path: Path | str) -> str:
    value = str(path)
    if value.casefold().startswith("\\\\?\\unc\\"):
        return "\\\\" + value[8:]
    if value.startswith("\\\\?\\") and re.match(r"[A-Za-z]:\\", value[4:]):
        return value[4:]
    return value

def _io_path(path: Path) -> Path:
    # Prefix roots before recursive enumeration, not only individual writes:
    # descendants may cross MAX_PATH even when the root itself is short.
    if os.name == "nt" and not str(path).startswith("\\\\?\\"):
        return Path(_extended_windows_path(os.path.abspath(path)))
    return path

def _validate_windows_output_path(path: Path, *, label: str = "Output path") -> Path:
    """Validate the real Windows filesystem limits without imposing legacy MAX_PATH."""
    if os.name != "nt":
        return path

    for part in path.parts:
        if part in {path.anchor, "\\"} or (len(part) == 3 and part[1:] == ":\\"):
            continue
        if _utf16_units(part) > _WINDOWS_MAX_COMPONENT_UTF16:
            raise RepairError(
                f"{label} component exceeds the Windows 255 UTF-16-unit limit: {part!r}"
            )

    absolute = _io_path(path)
    if _utf16_units(str(absolute)) > _WINDOWS_MAX_PATH_UTF16:
        raise RepairError(
            f"{label} exceeds the Windows path-length limit and cannot be used: {path}"
        )
    # Preserve ordinary short paths for direct helper callers. Roots of
    # actual repair/extraction runs already use the extended form.
    return absolute if _utf16_units(str(absolute)) >= 248 else path

def _existing_disk_anchor(path: Path) -> Path:
    candidate = path
    while not candidate.exists():
        parent = candidate.parent
        if parent == candidate:
            break
        candidate = parent
    return candidate

def _disk_volume_key(path: Path) -> str:
    if os.name == "nt":
        drive = path.drive
        if drive.casefold().startswith("\\\\?\\unc\\"):
            drive = "\\\\" + drive[8:]
        elif drive.startswith("\\\\?\\"):
            drive = drive[4:]
        return drive.casefold() if drive else str(path.anchor).casefold()
    try:
        return f"dev:{path.stat().st_dev}"
    except OSError:
        return str(path.resolve())

def _check_cancelled() -> None:
    event = getattr(_WORKER_CONTEXT, "cancel_event", None)
    if event is not None and event.is_set():
        raise CancelledError("Repair cancelled by user")

@contextmanager
def _download_worker_context(
    cancel_event: threading.Event, progress: OverallDownloadProgress
):
    # Only download workers use this context; unrelated repair operations keep
    # their original console/progress and disk-space behavior.
    _WORKER_CONTEXT.cancel_event = cancel_event
    _WORKER_CONTEXT.progress = progress
    try:
        yield
    finally:
        del _WORKER_CONTEXT.cancel_event
        del _WORKER_CONTEXT.progress

def _worker_message(message: str, *, warning: bool = False) -> None:
    progress = getattr(_WORKER_CONTEXT, "progress", None)
    if progress is None:
        if warning:
            print_warning(message)
        else:
            with _CONSOLE_LOCK:
                print(message, flush=True)
        return
    with progress.message_scope():
        if warning:
            print_warning(message)
        else:
            print(message, flush=True)

def _warn_low_disk_space(path: Path, free: int) -> None:
    if free > DISK_LOW_WARNING_BYTES:
        return
    key = _disk_volume_key(path)
    with _DISK_WARN_LOCK:
        if key in _LOW_DISK_WARNED:
            return
        _LOW_DISK_WARNED.add(key)
    _worker_message(
        f"Only {_format_bytes(free)} of free space remains on the output drive ({path.anchor or path}).",
        warning=True,
    )

def _require_free_space(path: Path, size: int, display: str, *, reserve: int = DISK_SAFETY_HEADROOM_BYTES) -> None:
    """Fail before a known-size research/staging write if it will not fit."""
    anchor = _existing_disk_anchor(path)
    usage = shutil.disk_usage(anchor)
    needed = size + reserve
    if usage.free < needed:
        raise InsufficientDiskSpaceError(
            f"Insufficient disk space for {display}: {_format_bytes(needed)} needed "
            f"(including reserve), {_format_bytes(usage.free)} available on {anchor}."
        )

def _report_download_space(path: Path, size: int) -> None:
    if size <= 0:
        return
    anchor = _existing_disk_anchor(path)
    try:
        free = shutil.disk_usage(anchor).free
    except OSError as exc:
        print_warning(f"Could not check planned download space: {exc}", prefix="[Disk]")
        return
    print(f"[Disk] Free: {_format_bytes(free)} | Planned CDN data: {_format_bytes(size)}")
    if free < size + DISK_SAFETY_HEADROOM_BYTES:
        print_warning(
            "Planned downloads may exceed available space. Replacements can reclaim "
            "space; individual writes still wait safely if the drive fills.",
            prefix="[Disk]",
        )

def _is_disk_full_error(exc: OSError) -> bool:
    disk_errnos = {errno.ENOSPC}
    edquot = getattr(errno, "EDQUOT", None)
    if edquot is not None:
        disk_errnos.add(edquot)
    return exc.errno in disk_errnos or getattr(exc, "winerror", None) in {39, 112}

def _wait_for_disk_space(
    path: Path,
    required_bytes: int,
    display_name: str,
) -> None:
    """Wait until the destination volume can hold the next atomic write safely."""
    required_bytes = max(0, int(required_bytes))
    needed = required_bytes + DISK_SAFETY_HEADROOM_BYTES
    line = TransientLine(min_interval=0.20)
    waiting = False
    worker_progress = getattr(_WORKER_CONTEXT, "progress", None)
    try:
        while True:
            _check_cancelled()
            anchor = _existing_disk_anchor(path)
            usage = shutil.disk_usage(anchor)
            free = int(usage.free)
            _warn_low_disk_space(anchor, free)

            if needed > int(usage.total):
                raise RepairError(
                    f"{_format_bytes(needed)} would be required on the output volume for {display_name}, "
                    f"but the volume capacity is only {_format_bytes(int(usage.total))}."
                )
            if free >= needed:
                if waiting and (worker_progress is not None or not line.interactive):
                    _worker_message(f"[Resumed] Disk space available | {display_name}")
                return

            if not waiting and (worker_progress is not None or not line.interactive):
                _worker_message(
                    f"[Waiting] {_format_bytes(needed)} needed / {_format_bytes(free)} available "
                    f"| Free disk space to continue | {display_name}"
                )
            waiting = True
            if worker_progress is not None:
                event = _WORKER_CONTEXT.cancel_event
                if event.wait(DISK_WAIT_INTERVAL_SECONDS):
                    _check_cancelled()
                continue
            plain_prefix = (
                f"[Waiting] {_format_bytes(needed)} needed / {_format_bytes(free)} available "
                f"| Free disk space to continue | "
            )
            styled_prefix = (
                f"[Waiting] {_color(_format_bytes(needed), ANSI_CYAN, sys.stdout)} needed / "
                f"{_format_bytes(free)} available | Free disk space to continue | "
            )
            width = max(20, shutil.get_terminal_size((120, 24)).columns)
            available = max(4, width - len(plain_prefix) - 1)
            shown = display_name
            if len(shown) > available:
                shown = shown[-available:] if available <= 3 else "..." + shown[-(available - 3):]
            line.render(styled_prefix + shown, plain_prefix + shown, force=True)
            time.sleep(DISK_WAIT_INTERVAL_SECONDS)
    finally:
        if waiting:
            line.finish()

def _ensure_directory_with_disk_wait(path: Path, display_name: str) -> None:
    path = _validate_windows_output_path(path, label="Output directory")
    while True:
        _check_cancelled()
        try:
            path.mkdir(parents=True, exist_ok=True)
            return
        except OSError as exc:
            if not _is_disk_full_error(exc):
                raise
            _wait_for_disk_space(path.parent, 0, display_name)

class TransientLine:
    """Single-line interactive status renderer that overwrites in place.

    A refresh writes the new frame first and only pads any remainder from the
    previous frame. It never clears the row before drawing the replacement,
    avoiding the blank-frame flicker that a clear-then-redraw loop can cause.
    """

    def __init__(self, *, min_interval: float = 0.10, show_after: float = 0.0):
        self.min_interval = min_interval
        self.show_after = show_after
        self.started = time.monotonic()
        self.last_render = 0.0
        self.interactive = (not getattr(_WORKER_CONTEXT, "quiet_progress", False)
                            and bool(getattr(sys.stdout, "isatty", lambda: False)()))
        self._visible = False
        self._previous_width = 0

    def ready(self, *, force: bool = False) -> bool:
        if not self.interactive:
            return False
        now = time.monotonic()
        if not self._visible and now - self.started < self.show_after:
            return False
        return force or now - self.last_render >= self.min_interval

    def render(
        self,
        styled_text: str,
        plain_text: str,
        *,
        force: bool = False,
    ) -> bool:
        if not self.interactive:
            return False
        now = time.monotonic()
        if not self._visible and now - self.started < self.show_after:
            return False
        if not force and now - self.last_render < self.min_interval:
            return False
        self.last_render = now

        # Callers keep their frame below the terminal width. Padding is appended
        # in the same write so shorter updates cannot leave stale characters and
        # no empty frame is displayed between updates.
        visible_width = len(plain_text)
        columns = max(1, shutil.get_terminal_size((120, 24)).columns)
        max_padding = max(0, columns - 1 - visible_width)
        padding = " " * min(
            max(0, self._previous_width - visible_width),
            max_padding,
        )
        # After erasing a stale tail, move the visible console cursor back to
        # the end of the current frame instead of leaving it at the end of the
        # invisible padding. Backspace works in the classic Windows console too,
        # so this does not require VT cursor-positioning support.
        cursor_back = "\b" * len(padding)
        sys.stdout.write("\r" + styled_text + padding + cursor_back)
        sys.stdout.flush()
        self._previous_width = visible_width
        self._visible = True
        return True

    def finish(self, *, defer_flush: bool = False) -> None:
        if not self.interactive or not self._visible:
            return
        columns = max(1, shutil.get_terminal_size((120, 24)).columns)
        clear_width = min(self._previous_width, max(0, columns - 1))
        sys.stdout.write("\r" + (" " * clear_width) + "\r")
        if not defer_flush:
            sys.stdout.flush()
        self._visible = False
        self._previous_width = 0

class ActivityProgress:
    def __init__(
        self,
        label: str,
        total: int | None = None,
        *,
        show_after: float = 0.15,
    ):
        self.label = label
        self.total = total if total is not None and total >= 0 else None
        self.current = 0
        self.started = time.monotonic()
        self.line = TransientLine(show_after=show_after)

    def update(
        self,
        current: int,
        *,
        detail: str | None = None,
        extra: str | None = None,
        force: bool = False,
    ) -> None:
        self.current = max(0, current)
        # Avoid formatting, color and terminal-size queries on updates that
        # would be throttled by the renderer anyway.
        if not self.line.ready(force=force):
            return

        if self.total is not None and self.total > 0:
            percent = min(100.0, self.current * 100.0 / self.total)
            active = f"{self.current} / {self.total} ({percent:.1f}%)"
        else:
            active = f"{self.current}"

        elapsed = max(0.0, time.monotonic() - self.started)
        rate = (
            f"{self.current / elapsed:.0f}/s"
            if elapsed >= 0.5 and self.current > 0
            else None
        )

        width = max(20, shutil.get_terminal_size((120, 24)).columns)
        max_width = max(1, width - 1)
        plain_prefix = f"[{self.label}] {active}"
        styled_prefix = f"[{self.label}] {_color(active, ANSI_CYAN, sys.stdout)}"
        if len(plain_prefix) > max_width and self.total is not None and self.total > 0:
            percent = min(100.0, self.current * 100.0 / self.total)
            active = f"{percent:.1f}%"
            plain_prefix = f"[{self.label}] {active}"
            styled_prefix = f"[{self.label}] {_color(active, ANSI_CYAN, sys.stdout)}"
        if len(plain_prefix) > max_width:
            active = f"{self.current}"
            plain_prefix = f"[{self.label}] {active}"
            styled_prefix = f"[{self.label}] {_color(active, ANSI_CYAN, sys.stdout)}"

        # Prefer the operation-specific counters over the generic rate when a
        # narrow terminal cannot fit both. Never allow a transient frame to wrap.
        pieces: list[str] = []
        if rate:
            pieces.append(rate)
        if extra:
            pieces.append(extra)
        middle = "" if not pieces else " | " + " | ".join(pieces)
        if len(plain_prefix) + len(middle) > max_width and rate and extra:
            middle = " | " + extra
        if len(plain_prefix) + len(middle) > max_width:
            available = max(0, max_width - len(plain_prefix) - 3)
            if available > 0:
                raw_middle = middle[3:] if middle.startswith(" | ") else middle
                if len(raw_middle) > available:
                    raw_middle = raw_middle[:max(0, available - 3)] + "..."
                middle = " | " + raw_middle
            else:
                middle = ""

        suffix = ""
        if detail:
            fixed = len(plain_prefix) + len(middle) + 3
            available = max(0, max_width - fixed)
            if available > 0:
                if len(detail) <= available:
                    shown_detail = detail
                elif available <= 3:
                    shown_detail = detail[-available:]
                else:
                    shown_detail = "..." + detail[-(available - 3):]
                suffix = " | " + shown_detail

        plain = plain_prefix + middle + suffix
        styled = styled_prefix + middle + suffix
        self.line.render(styled, plain, force=force)

    def finish(self) -> None:
        self.line.finish()

class DownloadProgress:
    def __init__(
        self,
        name: str,
        total: int | None,
        *,
        label: str = "Downloading",
        show_after: float = 0.0,
    ):
        self.name = name
        self.label = label
        self.total = total if total is not None and total >= 0 else None
        self.completed = 0
        self.samples: deque[tuple[float, int]] = deque([(time.monotonic(), 0)])
        self.line = TransientLine(show_after=show_after)

    def _speed(self, now: float) -> float:
        self.samples.append((now, self.completed))
        while len(self.samples) > 1 and now - self.samples[0][0] > 2.0:
            self.samples.popleft()
        if len(self.samples) < 2:
            return 0.0
        elapsed = self.samples[-1][0] - self.samples[0][0]
        if elapsed <= 0:
            return 0.0
        return (self.samples[-1][1] - self.samples[0][1]) / elapsed

    def _display_path(self, prefix_len: int) -> str:
        width = shutil.get_terminal_size((120, 24)).columns
        available = max(4, width - prefix_len - 1)
        if len(self.name) <= available:
            return self.name
        if available <= 3:
            return self.name[-available:]
        return "..." + self.name[-(available - 3):]

    def update(self, amount: int, *, force: bool = False) -> None:
        self.completed += amount
        if not self.line.ready(force=force):
            return
        now = time.monotonic()
        speed = self._speed(now)
        if self.total is not None and self.total > 0:
            percent = min(100.0, self.completed * 100.0 / self.total)
            progress = f"{_format_bytes(self.completed)} / {_format_bytes(self.total)} ({percent:.1f}%)"
        else:
            progress = _format_bytes(self.completed)
        speed_text = f"{_format_bytes(int(speed))}/s"
        width = max(20, shutil.get_terminal_size((120, 24)).columns)
        plain_prefix = f"[{self.label}] {progress} | {speed_text} | "
        styled_prefix = (
            f"[{self.label}] {_color(progress, ANSI_CYAN, sys.stdout)} | {speed_text} | "
        )

        # Keep a useful path tail visible on narrow consoles instead of letting
        # the transient row wrap onto a second line.
        if len(plain_prefix) + 4 > width - 1 and self.total is not None and self.total > 0:
            percent = min(100.0, self.completed * 100.0 / self.total)
            progress = f"{percent:.1f}%"
            plain_prefix = f"[{self.label}] {progress} | {speed_text} | "
            styled_prefix = (
                f"[{self.label}] {_color(progress, ANSI_CYAN, sys.stdout)} | {speed_text} | "
            )
        if len(plain_prefix) + 4 > width - 1:
            plain_prefix = f"[{self.label}] {progress} | "
            styled_prefix = f"[{self.label}] {_color(progress, ANSI_CYAN, sys.stdout)} | "

        path = self._display_path(len(plain_prefix))
        self.line.render(styled_prefix + path, plain_prefix + path, force=force)

    def finish(self, *, defer_flush: bool = False) -> None:
        self.line.finish(defer_flush=defer_flush)

class OverallDownloadProgress:
    def __init__(self, total: int, files_total: int):
        self.total = max(0, int(total))
        self.files_total = max(0, int(files_total))
        self.completed = 0
        self.files_completed = 0
        self.wire_bytes = 0
        self._settled_wire_bytes = 0
        self._active: dict[int, tuple[int, int]] = {}
        self._lock = threading.RLock()
        now = time.monotonic()
        self.samples: deque[tuple[float, int]] = deque([(now, 0)])
        self.line = TransientLine(show_after=0.0)

    def _speed(self, now: float) -> float:
        if not self.samples or self.samples[-1][1] != self.wire_bytes:
            self.samples.append((now, self.wire_bytes))
        while (
            len(self.samples) > 1
            and now - self.samples[0][0] > DOWNLOAD_SPEED_WINDOW_SECONDS
        ):
            self.samples.popleft()
        if len(self.samples) < 2:
            return 0.0
        elapsed = self.samples[-1][0] - self.samples[0][0]
        if elapsed < DOWNLOAD_ETA_MIN_SAMPLE_SECONDS:
            return 0.0
        return (self.samples[-1][1] - self.samples[0][1]) / elapsed

    def _render(self, *, force: bool = False) -> None:
        if not self.line.ready(force=force):
            return
        now = time.monotonic()
        speed = self._speed(now)
        current = self.completed + self.wire_bytes - self._settled_wire_bytes
        if self.total:
            current = min(self.total, current)
            percent = min(100.0, current * 100.0 / self.total)
            progress = (
                f"{_format_bytes(current)} / {_format_bytes(self.total)} "
                f"({percent:.1f}%)"
            )
        else:
            progress = _format_bytes(current)

        speed_text = f"{_format_bytes(int(speed))}/s" if speed > 0 else "calculating..."
        remaining = max(0, self.total - current)
        eta_text = (
            f"ETA {_format_duration(remaining / speed)}"
            if speed > 0 and self.total > 0
            else "ETA calculating..."
        )
        file_text = (
            f"{self.files_completed}/{self.files_total} files"
            if self.files_total
            else "0 files"
        )
        plain_prefix = f"[Saving] {progress} | {speed_text} | {eta_text} | {file_text}"
        styled_prefix = (
            f"[Saving] {_color(progress, ANSI_CYAN, sys.stdout)} | "
            f"{speed_text} | {eta_text} | {file_text}"
        )

        width = max(20, shutil.get_terminal_size((120, 24)).columns)
        max_width = max(1, width - 1)
        if len(plain_prefix) > max_width:
            plain_prefix = f"[Saving] {progress} | {speed_text} | {eta_text}"
            styled_prefix = (
                f"[Saving] {_color(progress, ANSI_CYAN, sys.stdout)} | "
                f"{speed_text} | {eta_text}"
            )
        if len(plain_prefix) > max_width:
            plain_prefix = f"[Saving] {progress} | {speed_text}"
            styled_prefix = (
                f"[Saving] {_color(progress, ANSI_CYAN, sys.stdout)} | {speed_text}"
            )
        if len(plain_prefix) > max_width and self.total > 0:
            percent = min(100.0, current * 100.0 / self.total)
            progress = f"{percent:.1f}%"
            plain_prefix = f"[Saving] {progress} | {speed_text}"
            styled_prefix = (
                f"[Saving] {_color(progress, ANSI_CYAN, sys.stdout)} | {speed_text}"
            )
        if len(plain_prefix) > max_width:
            plain_prefix = f"[Saving] {progress}"
            styled_prefix = f"[Saving] {_color(progress, ANSI_CYAN, sys.stdout)}"

        self.line.render(styled_prefix, plain_prefix, force=force)

    def start_attempt(self, planned_size: int | None) -> None:
        with self._lock:
            thread_id = threading.get_ident()
            previous = self._active.get(thread_id)
            if previous is not None:
                self._settled_wire_bytes += previous[1]
            self._active[thread_id] = (
                max(0, int(planned_size or 0)),
                0,
            )
            self._render(force=True)

    def update(self, amount: int, *, force: bool = False) -> None:
        with self._lock:
            thread_id = threading.get_ident()
            active = self._active.get(thread_id)
            if active is None:
                return
            planned, current = active
            amount = max(0, int(amount))
            self._active[thread_id] = (planned, current + amount)
            self.wire_bytes += amount
            self._render(force=force)

    def commit_attempt(self, actual_size: int) -> None:
        with self._lock:
            active = self._active.pop(threading.get_ident(), None)
            if active is None:
                return
            planned_size, received = active
            self._settled_wire_bytes += received
            actual_size = max(0, int(actual_size))
            if planned_size != actual_size:
                self.total = max(0, self.total + actual_size - planned_size)
            self.completed += actual_size
            self.files_completed += 1
            self._render(force=True)

    def exclude_local(self, planned_size: int) -> None:
        # A planned download may instead be resolved by a verified local object.
        with self._lock:
            self.total = max(0, self.total - planned_size)
            self.files_total = max(0, self.files_total - 1)
            self._render(force=True)

    def rollback_attempt(self) -> None:
        with self._lock:
            active = self._active.pop(threading.get_ident(), None)
            if active is None:
                return
            self._settled_wire_bytes += active[1]
            self._render(force=True)

    @contextmanager
    def message_scope(self):
        with self._lock:
            self.line.finish()
            try:
                yield
            finally:
                self._render(force=True)

    def finish(self) -> None:
        with self._lock:
            self.line.finish()

MANIFEST_RE = re.compile(
    r"^B\.Cache\.(?P<kind>Windows|Dx11(?!_)|Dx12(?!_))"
    r"(?P<suffix>_[A-Za-z0-9]+)?\.bin!"
    r"(?P<type>[0-9A-Fa-f]+)_(?P<hash>[A-Za-z0-9+\-]+)$"
)
H_CACHE_B_CACHE_RE = re.compile(
    r"^/B\.Cache\.(?P<kind>Windows|Dx11(?!_)|Dx12(?!_))"
    r"(?P<suffix>_[A-Za-z0-9]+)?\.bin$"
)
H_CACHE_FILE_RE = re.compile(
    r"^H\.Cache\.bin!(?P<type>[0-9A-Fa-f]+)_" + re.escape(H_CACHE_SENTINEL_HASH) + r"$"
)

OPENWF_404_RE = re.compile(
    r"\bGET\s+(?P<path>/(?:0(?:_[A-Za-z0-9]+)?|9|A)/\S+)\s+404(?:\s|$)"
)
CDN_OBJECT_RE = re.compile(
    r"^/(?P<namespace>0(?:_[A-Za-z0-9]+)?|9|A)"
    r"(?P<logical>/[^!\r\n]+)!"
    r"(?P<type>[0-9A-Fa-f]+)_(?P<hash>[A-Za-z0-9+\-]+)$"
)
CONTENT_OBJECT_RE = re.compile(
    r"^(?P<namespace>0(?:_[A-Za-z0-9]+)?|9|A)"
    r"(?P<logical>/[^!\r\n]+)!"
    r"(?P<type>[0-9A-Fa-f]+)_(?P<hash>[A-Za-z0-9+\-]+)$"
)
PACKAGES_OBJECT_RE = re.compile(
    r"^Packages\.bin!(?P<type>[0-9A-Fa-f]+)_(?P<hash>[A-Za-z0-9+\-]+)$"
)
class RepairError(RuntimeError):
    pass

class OodleRuntimeError(RuntimeError):
    """A local decoder installation failure, not a damaged asset."""

def _validate_download_workers(workers: int) -> None:
    if type(workers) is not int or not 1 <= workers <= MAX_DOWNLOAD_WORKERS:
        raise RepairError(f"Workers must be between 1 and {MAX_DOWNLOAD_WORKERS} (integer).")

def _ordered_worker_map(function, items, workers: int):
    if workers <= 1:
        for item in items:
            yield function(item)
        return

    cancel_event = threading.Event()

    def work(item):
        _WORKER_CONTEXT.quiet_progress = True
        _WORKER_CONTEXT.cancel_event = cancel_event
        try:
            _check_cancelled()
            return function(item)
        finally:
            del _WORKER_CONTEXT.cancel_event
            del _WORKER_CONTEXT.quiet_progress

    items = iter(items)
    pending = deque()
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="NCT-Work") as executor:
        def submit(item):
            try:
                return executor.submit(work, item)
            except RuntimeError as exc:
                raise RepairError(f"Could not schedule repair with {workers} workers: {exc}. "
                                  "Try a lower -j/--workers value.") from exc

        try:
            for _ in range(workers):
                try:
                    item = next(items)
                except StopIteration:
                    break
                pending.append(submit(item))
            while pending:
                result = pending.popleft().result()
                try:
                    item = next(items)
                except StopIteration:
                    pass
                else:
                    pending.append(submit(item))
                yield result
        finally:
            cancel_event.set()
            for future in pending:
                future.cancel()

class InsufficientDiskSpaceError(RepairError):
    pass

class UnsupportedManifestVersionError(RepairError):
    """The target B.Cache manifest uses a format version we have not validated."""

class PackagesAmbiguityError(RepairError):
    """Multiple integrity-valid captured Packages.bin objects are ambiguous."""

class UnsupportedPackagesVersionError(RepairError):
    """The one selected Packages.bin uses a format version we have not validated."""

class UnsupportedPackagesLayoutError(RepairError):
    """The one integrity-valid Packages.bin cannot be parsed by the validated layout."""

# EXE type extraction cache scope
@dataclass(frozen=True, slots=True)
class TypePatternRow:
    type_id: int
    patterns: tuple[str, ...]
    note: str = ""

@dataclass(frozen=True, slots=True)
class ObservedObject:
    namespace: str
    logical_path: str
    type_id: int
    expected_hash: str
    path: Path

@dataclass(frozen=True, slots=True)
class ExeTypeTables:
    extension_rows: tuple[TypePatternRow, ...]
    native_types: dict[str, int]

def _load_optional_type_dependencies():
    try:
        import pefile  # type: ignore
        import capstone  # type: ignore
        from capstone import x86  # type: ignore
    except ImportError as exc:
        raise RepairError(
            "Warframe.x64.exe type extraction requires pefile and capstone. "
            "Install the bundled requirements.txt with: "
            "py -3.14 -m pip install -r requirements.txt"
        ) from exc
    return pefile, capstone, x86

class _WarframeTypeExtractor:
    """Evaluate Warframe's cache-type getter functions without launching the game.

    This is adapted from the find_types.py/wfemu.py research implementation that
    preceded this standalone repairer. It intentionally implements only the small
    x86-64 instruction subset needed by the type getters and static type-registration
    code; see Warframe-Patch-Repair for provenance and scope.
    """

    PLATFORM_WINDOWS = 0
    SHADER_PLATFORMS = {0x9: "DX11 (Content/9)", 0xA: "DX12 (Content/A)"}
    EXT_SLOT = 22
    TYPE_SLOT = EXT_SLOT + 12

    def __init__(self, exe_path: Path):
        pefile, capstone, x86 = _load_optional_type_dependencies()
        self.capstone = capstone
        self.x86 = x86
        try:
            self.pe = pefile.PE(str(exe_path), fast_load=True)
        except Exception as exc:
            raise RepairError(f"Could not parse Warframe executable {exe_path}: {exc}") from exc

        self.base = self.pe.OPTIONAL_HEADER.ImageBase
        self.img = self.pe.get_memory_mapped_image()
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.md.detail = True
        try:
            self.text = next(s for s in self.pe.sections if s.Name.startswith(b".text"))
            self.rdata = next(s for s in self.pe.sections if s.Name.startswith(b".rdata"))
        except StopIteration as exc:
            raise RepairError("Warframe executable is missing .text or .rdata.") from exc

        self.text_lo = self.text.VirtualAddress
        self.text_hi = min(len(self.img), self.text_lo + self.text.Misc_VirtualSize)
        self.rdata_lo = self.rdata.VirtualAddress
        self.rdata_hi = min(len(self.img), self.rdata_lo + self.rdata.Misc_VirtualSize)
        self._getter_results: dict[tuple[int, int], int] = {}
        self._factory_vtables: dict[int, int | None] = {}
        self.m64 = (1 << 64) - 1
        self.full: dict[str, tuple[str, int]] = {}
        regs = [
            ("rax", "eax", "ax", "al"), ("rbx", "ebx", "bx", "bl"),
            ("rcx", "ecx", "cx", "cl"), ("rdx", "edx", "dx", "dl"),
            ("rsi", "esi", "si", "sil"), ("rdi", "edi", "di", "dil"),
            ("rbp", "ebp", "bp", "bpl"), ("rsp", "esp", "sp", "spl"),
        ] + [(f"r{i}", f"r{i}d", f"r{i}w", f"r{i}b") for i in range(8, 16)]
        for r64, r32, r16, r8 in regs:
            self.full[r64] = (r64, 64)
            self.full[r32] = (r64, 32)
            self.full[r16] = (r64, 16)
            self.full[r8] = (r64, 8)

    class Fail(Exception):
        pass

    def q(self, rva: int) -> int:
        return struct.unpack_from("<Q", self.img, rva)[0]

    def run(self, fn: int, dl: int, max_steps: int = 400, globals_: dict[int, int] | None = None) -> int:
        x86 = self.x86
        globals_ = globals_ or {}
        regs = {k: 0 for k in {v[0] for v in self.full.values()}}
        regs["rdx"] = dl
        regs["rsp"] = 0x10000
        stack: dict[int, int] = {}
        zf = cf = sf = of = False
        pc = fn
        ret_stack: list[int | None] = [None]
        steps = 0

        def rget(name: str) -> int:
            full, bits = self.full[name]
            return regs[full] & ((1 << bits) - 1)

        def rset(name: str, value: int) -> None:
            full, bits = self.full[name]
            value &= (1 << bits) - 1
            if bits in {32, 64}:
                regs[full] = value
            else:
                regs[full] = (regs[full] & ~((1 << bits) - 1) & self.m64) | value

        def addr(ins, operand):
            mem = operand.mem
            if mem.base == x86.X86_REG_RIP:
                return "img", ins.address + ins.size + mem.disp
            value = mem.disp
            if mem.base:
                value += regs[self.full[ins.reg_name(mem.base)][0]]
            if mem.index:
                value += regs[self.full[ins.reg_name(mem.index)][0]] * mem.scale
            return "stk", value & self.m64

        def get(ins, operand) -> int:
            if operand.type == x86.X86_OP_IMM:
                return operand.imm & ((1 << (operand.size * 8)) - 1)
            if operand.type == x86.X86_OP_REG:
                return rget(ins.reg_name(operand.reg))
            kind, value = addr(ins, operand)
            if (
                kind == "stk"
                and self.rdata.VirtualAddress <= value
                < self.rdata.VirtualAddress + self.rdata.Misc_VirtualSize
            ):
                kind = "img"
            if kind == "img" and value in globals_:
                return globals_[value] & ((1 << (operand.size * 8)) - 1)
            if kind == "img":
                if not (
                    self.rdata.VirtualAddress <= value
                    < self.rdata.VirtualAddress + self.rdata.Misc_VirtualSize
                ):
                    raise self.Fail(f"reads runtime global at {ins.address:#x}")
                return int.from_bytes(self.img[value:value + operand.size], "little")
            if value < 0x8000 or value > 0x20000:
                raise self.Fail(f"reads object field at {ins.address:#x}")
            return stack.get(value, 0) & ((1 << (operand.size * 8)) - 1)

        def put(ins, operand, value: int) -> None:
            if operand.type == x86.X86_OP_REG:
                rset(ins.reg_name(operand.reg), value)
                return
            kind, address = addr(ins, operand)
            if kind != "stk" or address < 0x8000 or address > 0x20000:
                raise self.Fail("store outside stack")
            stack[address] = value & ((1 << (operand.size * 8)) - 1)

        def cond(cc: str) -> bool:
            values = {
                "e": zf, "z": zf, "ne": not zf, "nz": not zf,
                "b": cf, "c": cf, "ae": not cf, "nc": not cf,
                "be": cf or zf, "a": not (cf or zf),
                "l": sf != of, "ge": sf == of, "le": zf or sf != of,
                "g": not zf and sf == of, "s": sf, "ns": not sf,
            }
            if cc not in values:
                raise self.Fail(f"unsupported condition {cc}")
            return values[cc]

        while True:
            steps += 1
            if steps > max_steps:
                raise self.Fail("steps")
            ins = next(self.md.disasm(self.img[pc:pc + 16], pc), None)
            if ins is None:
                raise self.Fail("decode")
            mnemonic, operands = ins.mnemonic, ins.operands
            nxt = pc + ins.size

            if mnemonic == "ret":
                return_to = ret_stack.pop()
                if return_to is None:
                    return regs["rax"] & 0xFFFF
                regs["rsp"] += 8
                pc = return_to
                continue
            if mnemonic == "call":
                if operands[0].type != x86.X86_OP_IMM:
                    raise self.Fail("indirect call")
                regs["rsp"] -= 8
                ret_stack.append(nxt)
                pc = operands[0].imm
                continue
            if mnemonic == "jmp":
                if operands[0].type != x86.X86_OP_IMM:
                    raise self.Fail("indirect jmp")
                pc = operands[0].imm
                continue
            if mnemonic.startswith("j"):
                pc = operands[0].imm if cond(mnemonic[1:]) else nxt
                continue
            if mnemonic == "push":
                regs["rsp"] -= 8
                stack[regs["rsp"]] = get(ins, operands[0])
                pc = nxt
                continue
            if mnemonic == "pop":
                put(ins, operands[0], stack.get(regs["rsp"], 0))
                regs["rsp"] += 8
                pc = nxt
                continue
            if mnemonic == "nop":
                pc = nxt
                continue
            if mnemonic in {"mov", "movzx"}:
                put(ins, operands[0], get(ins, operands[1]))
                pc = nxt
                continue
            if mnemonic == "movsx":
                value = get(ins, operands[1])
                bits = operands[1].size * 8
                if value >> (bits - 1):
                    value -= 1 << bits
                put(ins, operands[0], value)
                pc = nxt
                continue
            if mnemonic == "lea":
                _kind, value = addr(ins, operands[1])
                put(ins, operands[0], value)
                pc = nxt
                continue
            if mnemonic.startswith("cmov"):
                if cond(mnemonic[4:]):
                    put(ins, operands[0], get(ins, operands[1]))
                elif operands[0].size == 4:
                    put(ins, operands[0], get(ins, operands[0]))
                pc = nxt
                continue
            if mnemonic.startswith("set"):
                put(ins, operands[0], 1 if cond(mnemonic[3:]) else 0)
                pc = nxt
                continue
            if mnemonic in {
                "add", "sub", "cmp", "and", "or", "xor", "test", "inc",
                "dec", "shl", "shr", "imul", "neg",
            }:
                bits = operands[0].size * 8
                mask = (1 << bits) - 1
                a = get(ins, operands[0])
                b = get(ins, operands[1]) if len(operands) > 1 else (1 if mnemonic in {"inc", "dec"} else 0)
                if mnemonic in {"add", "inc"}:
                    result = a + b
                elif mnemonic in {"sub", "cmp", "dec"}:
                    result = a - b
                elif mnemonic in {"and", "test"}:
                    result = a & b
                elif mnemonic == "or":
                    result = a | b
                elif mnemonic == "xor":
                    result = a ^ b
                elif mnemonic == "shl":
                    result = a << b
                elif mnemonic == "shr":
                    result = a >> b
                elif mnemonic == "neg":
                    result = -a
                else:
                    result = a * (get(ins, operands[2]) if len(operands) > 2 else b)

                if mnemonic in {"sub", "cmp"}:
                    cf = a < b
                elif mnemonic == "add":
                    cf = result > mask
                else:
                    cf = False
                result &= mask
                zf = result == 0
                sf = bool(result >> (bits - 1))
                of = False
                if mnemonic not in {"cmp", "test"}:
                    put(ins, operands[0], result)
                pc = nxt
                continue
            raise self.Fail(f"{ins.address:#x} {mnemonic} {ins.op_str}")

    def ext_list(self, getter: int) -> list[str]:
        # The candidate scan already identifies exactly LEA RAX,[RIP+disp32]; RET.
        # Decode its displacement directly instead of disassembling it again.
        if (getter < 0 or getter + 8 > len(self.img)
                or self.img[getter:getter + 3] != b"\x48\x8d\x05"
                or self.img[getter + 7] != 0xC3):
            return []
        target = getter + 7 + struct.unpack_from("<i", self.img, getter + 3)[0]
        output: list[str] = []
        for index in range(16):
            pointer_rva = target + 8 * index
            if not (0 <= pointer_rva <= len(self.img) - 8):
                break
            value = self.q(pointer_rva)
            if not value or not (0 < value - self.base < len(self.img)):
                break
            raw = self.img[value - self.base:value - self.base + 48].split(b"\0", 1)[0]
            if not raw or not all(32 <= byte < 127 for byte in raw):
                break
            output.append(raw.decode("ascii"))
        return output

    def runtime_global_of(self, error: str) -> int | None:
        match = re.search(r"reads runtime global at (0x[0-9a-f]+)", error)
        if not match:
            return None
        address = int(match.group(1), 16)
        ins = next(self.md.disasm(self.img[address:address + 16], address), None)
        if ins is None:
            return None
        for operand in ins.operands:
            if operand.type == self.x86.X86_OP_MEM and operand.mem.base == self.x86.X86_REG_RIP:
                return ins.address + ins.size + operand.mem.disp
        return None

    def run_with_globals(self, function: int, dl: int) -> int:
        globals_: dict[int, int] = {}
        for _ in range(8):
            try:
                return self.run(function, dl, globals_=globals_)
            except self.Fail as exc:
                global_rva = self.runtime_global_of(str(exc))
                if global_rva is None or global_rva in globals_:
                    raise
                globals_[global_rva] = 0
        raise self.Fail("too many globals")

    def _run_getter(self, function: int, dl: int) -> int:
        key = (function, dl)
        if key not in self._getter_results:
            self._getter_results[key] = self.run(function, dl)
        return self._getter_results[key]

    def extension_rows(self) -> tuple[TypePatternRow, ...]:
        rows: list[TypePatternRow] = []
        signature = re.compile(rb"\x48\x8d\x05(....)\xc3", re.S)
        progress = DownloadProgress(
            "extension rules", self.text_hi - self.text_lo, label="Analyzing PE", show_after=0.15
        )
        last = self.text_lo
        try:
            for match in signature.finditer(self.img, self.text_lo, self.text_hi):
                _check_cancelled()
                getter = match.start()
                if getter - last >= 1024 * 1024:
                    progress.update(getter - last)
                    last = getter
                patterns = self.ext_list(getter)
                if not patterns or not all(
                    re.fullmatch(r"[A-Za-z0-9_]*\.[A-Za-z0-9]{1,10}", pattern)
                    for pattern in patterns
                ):
                    continue
                needle = struct.pack("<Q", self.base + getter)
                pointer = self.img.find(needle, self.rdata_lo, self.rdata_hi)
                while pointer != -1:
                    slot = pointer + 12 * 8
                    if slot + 8 > len(self.img):
                        break
                    function = self.q(slot) - self.base
                    try:
                        windows_type = self._run_getter(function, self.PLATFORM_WINDOWS)
                        try:
                            dl5_type = self._run_getter(function, 5)
                        except self.Fail:
                            dl5_type = None
                        note = (
                            f"(dl=5: {dl5_type:X})"
                            if dl5_type is not None and dl5_type != windows_type
                            else ""
                        )
                        rows.append(TypePatternRow(windows_type, tuple(patterns), note))
                    except self.Fail as exc:
                        if self.runtime_global_of(str(exc)) is not None:
                            for dl, name in self.SHADER_PLATFORMS.items():
                                try:
                                    rows.append(
                                        TypePatternRow(
                                            self.run_with_globals(function, dl),
                                            tuple(patterns),
                                            name,
                                        )
                                    )
                                except self.Fail:
                                    pass
                    pointer = self.img.find(needle, pointer + 1, self.rdata_hi)
        finally:
            progress.finish()

        seen: set[tuple[int, tuple[str, ...], str]] = set()
        output: list[TypePatternRow] = []
        for row in rows:
            key = (row.type_id, row.patterns, row.note)
            if key not in seen:
                seen.add(key)
                output.append(row)
        output.sort(key=lambda row: (row.type_id, row.patterns, row.note))
        return tuple(output)

    def _section_of(self, target: int) -> str | None:
        for section in self.pe.sections:
            if section.VirtualAddress <= target < section.VirtualAddress + section.Misc_VirtualSize:
                return section.Name.rstrip(b"\0").decode("ascii", errors="replace")
        return None

    def _string_at(self, target: int) -> str | None:
        raw = self.img[target:target + 128].split(b"\0", 1)[0]
        if not raw or not all(32 <= byte < 127 for byte in raw):
            return None
        return raw.decode("ascii")

    def _rip_lea(self, ins) -> int | None:
        if (
            ins.mnemonic == "lea"
            and len(ins.operands) >= 2
            and ins.operands[1].type == self.x86.X86_OP_MEM
            and ins.operands[1].mem.base == self.x86.X86_REG_RIP
        ):
            return ins.address + ins.size + ins.operands[1].mem.disp
        return None

    def _function_starts(self) -> list[int]:
        try:
            pdata = next(section for section in self.pe.sections if section.Name.startswith(b".pdata"))
        except StopIteration as exc:
            raise RepairError("Warframe executable is missing .pdata.") from exc
        data = memoryview(self.img)[pdata.VirtualAddress:pdata.VirtualAddress + pdata.Misc_VirtualSize]
        starts = sorted(
            start for start, _, _ in struct.iter_unpack("<III", data[:len(data) // 12 * 12])
            if start
        )
        if not starts:
            raise RepairError("Warframe executable has no usable .pdata function entries.")
        return starts

    def _find_register(self) -> int:
        package = self.img.find(b"\0/EE/Types/GraphicsRes/\0")
        if package < 0:
            raise RepairError("Could not locate the native-type registration package string.")
        package += 1
        votes: Counter[int] = Counter()
        signature = re.compile(rb"\x48\x8d\x15(....)", re.S)
        for match in signature.finditer(self.img, self.text_lo, self.text_hi):
            address = match.start()
            if address + 7 + struct.unpack("<i", match.group(1))[0] != package:
                continue
            calls = [
                ins.operands[0].imm
                for ins in self.md.disasm(self.img[address:address + 0x60], address)
                if ins.mnemonic == "call"
                and ins.operands[0].type == self.x86.X86_OP_IMM
            ]
            if len(calls) >= 2:
                votes[calls[1]] += 1
        if not votes:
            raise RepairError("Could not identify the native-type registration function.")
        return votes.most_common(1)[0][0]

    def _vtable_of(self, factory: int, depth: int = 0) -> int | None:
        last = None
        pending = None
        calls: list[int] = []
        for index, ins in enumerate(self.md.disasm(self.img[factory:factory + 800], factory)):
            target = self._rip_lea(ins)
            if target is not None:
                pending = (
                    (ins.reg_name(ins.operands[0].reg), target)
                    if self._section_of(target) == ".rdata"
                    else None
                )
            elif (
                ins.mnemonic == "mov"
                and pending
                and ins.operands[0].type == self.x86.X86_OP_MEM
                and ins.operands[0].mem.disp == 0
                and ins.operands[0].mem.index == 0
                and ins.operands[1].type == self.x86.X86_OP_REG
                and ins.reg_name(ins.operands[1].reg) == pending[0]
            ):
                last = pending[1]
            if ins.mnemonic == "call" and ins.operands[0].type == self.x86.X86_OP_IMM:
                calls.append(ins.operands[0].imm)
            if ins.mnemonic == "jmp" and ins.operands[0].type == self.x86.X86_OP_IMM and last is None and depth < 2:
                return self._vtable_of(ins.operands[0].imm, depth + 1)
            if ins.mnemonic in {"ret", "int3"} or index > 200:
                break
        if last is None and calls and depth < 2:
            return self._vtable_of(calls[0], depth + 1)
        return last

    def native_types(self) -> dict[str, int]:
        function_starts = self._function_starts()

        def fstart(address: int) -> int | None:
            index = bisect.bisect_right(function_starts, address) - 1
            return function_starts[index] if index >= 0 else None

        register = self._find_register()
        output: dict[str, int] = {}

        # The reference find_types.py used NumPy to vectorize this scan. A regex byte scan
        # keeps the repair package to pefile + capstone only while finding the same
        # direct E8 call sites.
        progress = DownloadProgress(
            "native type registrations", self.text_hi - self.text_lo, label="Analyzing PE", show_after=0.15
        )
        last = self.text_lo
        try:
            for match in re.compile(rb"\xE8").finditer(self.img, self.text_lo, self.text_hi):
                site = match.start()
                if site - last >= 1024 * 1024:
                    _check_cancelled()
                    progress.update(site - last)
                    last = site
                if site + 5 > self.text_hi:
                    continue
                relative = struct.unpack_from("<i", self.img, site + 1)[0]
                if site + 5 + relative != register:
                    continue

                function = fstart(site)
                if function is None:
                    continue
                strings: list[str] = []
                text_targets: list[int] = []
                for ins in self.md.disasm(self.img[function:site], function):
                    target = self._rip_lea(ins)
                    if target is None:
                        continue
                    section = self._section_of(target)
                    if section == ".text":
                        text_targets.append(target)
                    elif section == ".rdata":
                        value = self._string_at(target)
                        if value:
                            strings.append(value)

                package = next((value for value in strings[1:] if value.startswith("/")), None)
                if not strings or not package or not text_targets:
                    continue
                path = package + strings[0]
                factory = text_targets[-1]
                if factory not in self._factory_vtables:
                    self._factory_vtables[factory] = self._vtable_of(factory)
                vtable = self._factory_vtables[factory]
                if vtable is None:
                    continue
                slot = vtable + 8 * self.TYPE_SLOT
                if slot + 8 > len(self.img):
                    continue
                function = self.q(slot) - self.base
                try:
                    type_id = self._run_getter(function, self.PLATFORM_WINDOWS)
                except self.Fail:
                    # Platform-dependent native getters are not safe generic Content/0
                    # mappings. The reference extractor records those separately for
                    # shader namespaces; the repair resolver deliberately skips them.
                    continue
                if type_id:
                    output[path] = type_id
        finally:
            progress.finish()

        return output

    def extract(self, workers: int = 1) -> ExeTypeTables:
        if workers <= 1:
            return ExeTypeTables(self.extension_rows(), self.native_types())
        native = copy.copy(self)
        native.md = self.capstone.Cs(self.capstone.CS_ARCH_X86, self.capstone.CS_MODE_64)
        native.md.detail = True
        native._getter_results = {}
        native._factory_vtables = {}
        rows, native_types = _ordered_worker_map(
            lambda operation: operation(), (self.extension_rows, native.native_types), 2
        )
        return ExeTypeTables(rows, native_types)

def extract_type_tables_from_exe(exe_path: Path, *, workers: int = 1) -> ExeTypeTables:
    """Extract type tables without letting optional EXE analysis abort repair.

    The evaluator follows reverse-engineered machine-code patterns that can change
    between Warframe builds. Expected extractor failures already use RepairError;
    unexpected parser/emulator exceptions are normalized here so callers can fall
    back to patch, Packages.bin, base and optional OpenWF evidence.
    """
    try:
        extractor = _WarframeTypeExtractor(exe_path)
        return extractor.extract(workers) if workers > 1 else extractor.extract()
    except RepairError:
        raise
    except Exception as exc:
        detail = _single_line_console_text(exc) or exc.__class__.__name__
        raise RepairError(
            f"Unexpected Warframe executable analysis failure for {exe_path}: {detail}"
        ) from exc

# End EXE type extraction cache scope
def _type_cache_key(exe_path: Path) -> str:
    digest = hashlib.sha256()
    # Scope invalidation to the extractor and its table schema. Download,
    # progress and cache-comparison fixes need not reanalyze the same executable.
    digest.update(b"WFPR EXE type tables v2\0")
    if getattr(sys, "frozen", False):
        # Fingerprint of the ported extractor; refreshed when the extractor changes.
        digest.update(bytes.fromhex("f0a552b5e9cdbf55f7020cabd3487c49a53835b9ffb449d528ccdb7fe4bcf3dc"))
    else:
        source = Path(__file__).read_bytes()
        _, start, rest = source.partition(b"\n# EXE type extraction cache scope\n")
        extractor, end, _ = rest.partition(b"\n# End EXE type extraction cache scope\n")
        digest.update(hashlib.sha256(extractor if start and end else source).digest())
    for dependency in ("capstone", "pefile"):
        try:
            revision = package_version(dependency)
        except PackageNotFoundError:
            revision = "missing"
        digest.update(f"{dependency}={revision}\0".encode("utf-8"))
    with exe_path.open("rb") as source:
        size = os.fstat(source.fileno()).st_size
        progress = DownloadProgress(exe_path.name, size, label="Fingerprinting EXE", show_after=0.15)
        file_hash = hashlib.sha256()
        buffer = bytearray(1024 * 1024)
        view = memoryview(buffer)
        try:
            while count := source.readinto(buffer):
                file_hash.update(view[:count])
                progress.update(count)
        finally:
            progress.finish()
        digest.update(file_hash.digest())
    return digest.hexdigest()

def _read_type_cache(path: Path, key: str) -> ExeTypeTables:
    with path.open("r", encoding="utf-8") as source:
        data = json.load(source)
    if not isinstance(data, dict) or data.get("key") != key:
        raise ValueError("Type cache identity differs.")

    def valid_type(value) -> bool:
        return type(value) is int and 0 <= value <= 0xFFFF

    rows = data.get("extension_rows")
    native = data.get("native_types")
    if not isinstance(rows, list) or not isinstance(native, dict):
        raise ValueError("Invalid cached type tables.")
    if not all(isinstance(row, list) and len(row) == 3 and valid_type(row[0])
               and isinstance(row[1], list) and all(isinstance(p, str) for p in row[1])
               and isinstance(row[2], str) for row in rows):
        raise ValueError("Invalid cached extension rules.")
    if not all(isinstance(path, str) and valid_type(type_id) for path, type_id in native.items()):
        raise ValueError("Invalid cached native types.")
    extension_rows = tuple(
        TypePatternRow(type_id, tuple(patterns), note)
        for type_id, patterns, note in rows
    )
    return ExeTypeTables(extension_rows, native)

def cached_exe_type_tables(exe_path: Path, cache_dir: Path, *, workers: int = 1) -> tuple[ExeTypeTables, bool]:
    """Reuse complete PE analysis across runs only for the same content and parser."""
    def extract():
        return (
            extract_type_tables_from_exe(exe_path, workers=workers)
            if workers > 1
            else extract_type_tables_from_exe(exe_path)
        )

    try:
        key = _type_cache_key(exe_path)
    except OSError:
        return extract(), False
    cache_dir = _io_path(cache_dir)
    path = cache_dir / (key + ".json")
    try:
        return _read_type_cache(path, key), True
    except (OSError, ValueError, RecursionError):
        pass
    tables = extract()
    # A running update must not populate a cache under an obsolete executable
    # hash. The extra content read happens only on an explicit cache miss.
    try:
        if _type_cache_key(exe_path) != key:
            raise RepairError("Warframe executable changed during type analysis.")
    except OSError:
        return tables, False

    temporary = None
    try:
        cache_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=cache_dir, delete=False, suffix=".tmp"
        ) as output:
            temporary = Path(output.name)
            json.dump({
                "key": key,
                "extension_rows": [
                    [row.type_id, row.patterns, row.note]
                    for row in tables.extension_rows
                ],
                "native_types": tables.native_types,
            }, output, separators=(",", ":"), ensure_ascii=True)
        os.replace(temporary, path)
        temporary = None
    except OSError:
        # Optional cache storage must never stop an otherwise valid repair.
        pass
    finally:
        if temporary is not None:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass
    return tables, False

def find_warframe_exe(target_root: Path) -> Path | None:
    direct = target_root / "Warframe.x64.exe"
    return direct if direct.is_file() else None

@dataclass(frozen=True, slots=True)
class PatchTypeEvidence:
    exact_types: dict[tuple[str, str], int]
    group_exact_types: dict[tuple[str, str], int]
    parent_types: dict[tuple[str, str], int]
    pattern_types: dict[tuple[str, str], int]
    exact_objects: dict[ManifestAssetKey, ObservedObject]
    observations: int

def _namespace_group(namespace: str) -> str:
    return "0" if namespace.startswith("0") else namespace

def _record_type_consensus(hints: dict[tuple[str, str], int | None],
                           key: tuple[str, str], type_id: int | None) -> None:
    if hints.setdefault(key, type_id) != type_id:
        hints[key] = None

def _group_namespace_type_hints(
    hints: dict[tuple[str, str], int | None],
    target_groups: set[tuple[str, str]] | None = None,
) -> dict[tuple[str, str], int]:
    grouped: dict[tuple[str, str], int | None] = {}
    paths = {path for _, path in target_groups} if target_groups is not None else None
    for (namespace, logical_path), type_id in hints.items():
        if paths is not None and logical_path not in paths:
            continue
        key = (_namespace_group(namespace), logical_path)
        if target_groups is None or key in target_groups:
            _record_type_consensus(grouped, key, type_id)
    return {key: type_id for key, type_id in grouped.items() if type_id is not None}

class TypeResolver:
    def __init__(
        self,
        current_tables: ExeTypeTables | None,
        packages: PackagesParentIndex | None,
        patch_evidence: PatchTypeEvidence | None,
    ):
        self.current_tables = current_tables
        self.packages = packages
        self.patch_evidence = patch_evidence
        self._native_basename_map = (
            self._build_unique_native_basename_map(current_tables)
            if current_tables is not None
            else {}
        )
        self._exe_patterns: dict[str, dict[str, tuple[int, str] | None]] = {}
        self._exe_pattern_lengths: dict[str, tuple[int, ...]] = {}
        for group in ("0", "9", "A"):
            patterns: dict[str, tuple[int, str] | None] = {}
            if current_tables is not None:
                for row in current_tables.extension_rows:
                    if row.note.startswith("DX11") and group != "9":
                        continue
                    if row.note.startswith("DX12") and group != "A":
                        continue
                    for pattern in row.patterns:
                        suffix = pattern.lower()
                        if suffix not in patterns:
                            patterns[suffix] = (row.type_id, pattern)
                        else:
                            previous = patterns[suffix]
                            if previous is not None:
                                if previous[0] != row.type_id:
                                    patterns[suffix] = None
                                elif pattern < previous[1]:
                                    patterns[suffix] = (row.type_id, pattern)
            self._exe_patterns[group] = patterns
            self._exe_pattern_lengths[group] = tuple(sorted({len(p) for p in patterns}, reverse=True))
        patch_lengths: dict[str, set[int]] = defaultdict(set)
        if patch_evidence is not None:
            for group, pattern in patch_evidence.pattern_types:
                patch_lengths[group].add(len(pattern))
        self._patch_pattern_lengths = {
            group: tuple(sorted(lengths, reverse=True))
            for group, lengths in patch_lengths.items()
        }

    @staticmethod
    def _build_unique_native_basename_map(
        tables: ExeTypeTables,
    ) -> dict[str, tuple[int, str]]:
        """Map an unqualified native class name to a type only when unambiguous.

        Packages.bin may encode a parent type relative to the asset's package
        directory (for example .../MissionDecks/.../MissionRewardItemManifest),
        while the executable's canonical native type path is
        /Lotus/Types/Game/MissionRewardItemManifest.  The terminal class name is
        the same.  Accept that normalization only when every executable mapping
        with that terminal name agrees on one CDN type ID.
        """
        grouped: dict[str, tuple[int, str] | None] = {}
        for canonical_path, type_id in tables.native_types.items():
            basename = canonical_path.rsplit("/", 1)[-1].casefold()
            if not basename:
                continue
            if basename not in grouped:
                grouped[basename] = (type_id, canonical_path)
                continue
            previous = grouped[basename]
            if previous is not None:
                if previous[0] != type_id:
                    grouped[basename] = None
                elif canonical_path < previous[1]:
                    grouped[basename] = (type_id, canonical_path)
        return {name: row for name, row in grouped.items() if row is not None}

    def _native_type(
        self,
        logical_path: str,
        tables: ExeTypeTables | None,
        source_label: str,
    ) -> tuple[int, str] | None:
        if tables is None or self.packages is None:
            return None

        chain = _packages_parent_chain(logical_path, self.packages.parents)
        for parent in chain:
            type_id = tables.native_types.get(parent)
            if type_id is not None:
                return type_id, f"{source_label} native type {parent}"

        # If Packages.bin supplied a package-relative parent path, resolve its
        # terminal native class name against the executable.  This is not a
        # filename/path-family guess: Packages.bin provides the parent class and
        # the EXE provides the authoritative type mapping.  Ambiguous native
        # class names are deliberately rejected.
        # This resolver owns one matching-build EXE table, so a single prebuilt
        # basename map is sufficient; there is no need to key it by object identity.
        basename_map = self._native_basename_map
        for parent in chain:
            basename = parent.rsplit("/", 1)[-1].casefold()
            resolved = basename_map.get(basename)
            if resolved is None:
                continue
            type_id, canonical = resolved
            return (
                type_id,
                f"{source_label} unique native parent {parent.rsplit('/', 1)[-1]} "
                f"({canonical})",
            )

        return None

    def _pattern_type(
        self,
        logical_path: str,
        tables: ExeTypeTables | None,
        source_label: str,
        namespace: str,
    ) -> tuple[int, str] | None:
        if tables is None:
            return None
        lower = logical_path.lower()
        group = _namespace_group(namespace)
        if group not in self._exe_patterns:
            group = "0"
        patterns = self._exe_patterns[group]
        for length in self._exe_pattern_lengths[group]:
            if length > len(lower):
                continue
            suffix = lower[-length:] if length else ""
            if suffix not in patterns:
                continue
            resolved = patterns[suffix]
            if resolved is None:
                # An ambiguous longest match must not fall through to a
                # shorter, less specific rule.
                return None
            type_id, pattern = resolved
            return type_id, f"{source_label} filename pattern {pattern}"
        return None

    def _resolve_from(
        self,
        logical_path: str,
        tables: ExeTypeTables | None,
        source_label: str,
        namespace: str,
    ) -> tuple[int | None, str | None]:
        if _namespace_group(namespace) == "0":
            native = self._native_type(logical_path, tables, source_label)
            if native is not None:
                return native
        pattern = self._pattern_type(logical_path, tables, source_label, namespace)
        if pattern is not None:
            return pattern
        return None, None

    def resolve_patch(
        self,
        namespace: str,
        logical_path: str,
    ) -> tuple[int | None, str | None]:
        evidence = self.patch_evidence
        if evidence is None:
            return None, None

        exact = evidence.exact_types.get((namespace, logical_path))
        if exact is not None:
            return exact, "existing patch object"

        group = _namespace_group(namespace)
        group_exact = evidence.group_exact_types.get((group, logical_path))
        if group_exact is not None:
            return group_exact, "patch-local same-path namespace-group evidence"

        if self.packages is not None:
            for parent in _packages_parent_chain(logical_path, self.packages.parents):
                type_id = evidence.parent_types.get((group, parent))
                if type_id is not None:
                    return type_id, f"patch-local Packages.bin parent {parent}"

        lower = logical_path.lower()
        for length in self._patch_pattern_lengths.get(group, ()):
            if length > len(lower):
                continue
            pattern = lower[-length:] if length else ""
            type_id = evidence.pattern_types.get((group, pattern))
            if type_id is not None:
                return type_id, f"patch-local filename pattern {pattern}"

        return None, None

    def resolve_current(
        self, logical_path: str, namespace: str
    ) -> tuple[int | None, str | None]:
        return self._resolve_from(logical_path, self.current_tables, "current EXE", namespace)

def _iter_content_objects(content_root: Path):
    count = 0
    progress = ActivityProgress("Scanning patch")
    pending = [(str(_io_path(content_root)), "")]
    try:
        while pending:
            directory, prefix = pending.pop()
            with os.scandir(directory) as entries:
                for entry in entries:
                    relative = prefix + entry.name
                    if entry.is_dir(follow_symlinks=False):
                        pending.append((entry.path, relative + "/"))
                        continue
                    if "!" not in entry.name:
                        continue
                    match = CONTENT_OBJECT_RE.fullmatch(relative)
                    if match is None or not entry.is_file(follow_symlinks=False):
                        continue
                    count += 1
                    if count == 1 or count % 128 == 0:
                        progress.update(count, detail=relative)
                    yield ObservedObject(
                        namespace=match.group("namespace"),
                        logical_path=match.group("logical"),
                        type_id=int(match.group("type"), 16),
                        expected_hash=match.group("hash"),
                        path=Path(entry.path),
                    )
    except OSError as exc:
        raise RepairError(f"Could not scan existing OpenWF Content objects: {exc}") from exc
    finally:
        progress.finish()

def scan_existing_content_objects(content_root: Path) -> list[ObservedObject]:
    return list(_iter_content_objects(content_root))

def _candidate_learning_patterns(
    current_tables: ExeTypeTables | None,
    observations: list[ObservedObject],
) -> set[str]:
    patterns: set[str] = set()
    if current_tables is not None:
        for row in current_tables.extension_rows:
            patterns.update(pattern.lower() for pattern in row.patterns if pattern)

    for observation in observations:
        if not observation.logical_path.startswith(("/Lotus/", "/EE/", "/Temp/")):
            continue
        suffix = PurePosixPath(observation.logical_path.lower()).suffix
        if suffix:
            patterns.add(suffix)
    return patterns

def build_patch_type_evidence(
    observations: list[ObservedObject],
    packages: PackagesParentIndex | None,
    current_tables: ExeTypeTables | None,
) -> PatchTypeEvidence:
    exact_counts: dict[tuple[str, str], int | None] = {}
    group_exact_counts: dict[tuple[str, str], int | None] = {}
    parent_counts: dict[tuple[str, str], int | None] = {}
    pattern_counts: dict[tuple[str, str], int | None] = {}
    exact_object_candidates: dict[ManifestAssetKey, ObservedObject | None] = {}
    patterns = _candidate_learning_patterns(current_tables, observations)
    pattern_lengths = tuple(sorted({len(pattern) for pattern in patterns}, reverse=True))

    progress = ActivityProgress("Building type evidence", len(observations))
    try:
        for index, observation in enumerate(observations, 1):
            _record_type_consensus(exact_counts, (observation.namespace, observation.logical_path),
                                   observation.type_id)
            group = _namespace_group(observation.namespace)
            _record_type_consensus(group_exact_counts, (group, observation.logical_path),
                                   observation.type_id)
            key = (observation.namespace, observation.logical_path, observation.expected_hash)
            previous = exact_object_candidates.setdefault(key, observation)
            if previous is not None and previous.type_id != observation.type_id:
                exact_object_candidates[key] = None

            if observation.logical_path.startswith(("/Lotus/", "/EE/", "/Temp/")):
                if packages is not None:
                    for parent in _packages_parent_chain(observation.logical_path, packages.parents):
                        _record_type_consensus(parent_counts, (group, parent), observation.type_id)

                lower = observation.logical_path.lower()
                for length in pattern_lengths:
                    if length > len(lower):
                        continue
                    pattern = lower[-length:] if length else ""
                    if pattern in patterns:
                        _record_type_consensus(pattern_counts, (group, pattern), observation.type_id)

            if index == 1 or index % 64 == 0 or index == len(observations):
                progress.update(index, detail=observation.logical_path)
    finally:
        progress.finish()

    exact_types = {key: value for key, value in exact_counts.items() if value is not None}
    group_exact_types = {key: value for key, value in group_exact_counts.items() if value is not None}
    parent_types = {key: value for key, value in parent_counts.items() if value is not None}
    pattern_types = {key: value for key, value in pattern_counts.items() if value is not None}
    exact_objects = {key: value for key, value in exact_object_candidates.items() if value is not None}

    return PatchTypeEvidence(
        exact_types=exact_types,
        group_exact_types=group_exact_types,
        parent_types=parent_types,
        pattern_types=pattern_types,
        exact_objects=exact_objects,
        observations=len(observations),
    )

def build_type_resolver(
    target_root: Path,
    packages: PackagesParentIndex | None,
    observations: list[ObservedObject],
    *,
    patch_types_only: bool = False,
    type_cache: Path | None = None,
    workers: int = 1,
    current_tables: ExeTypeTables | None = None,
) -> TypeResolver:

    exe_path = find_warframe_exe(target_root)
    if current_tables is not None:
        print("[Types] Reusing verified launcherless EXE mappings.")
    elif exe_path is not None:
        try:
            print(f"[Types] Loading current-build cache type mappings for: {_display_path(exe_path)}")
            if type_cache is None:
                current_tables = extract_type_tables_from_exe(exe_path, workers=workers)
            else:
                current_tables, hit = cached_exe_type_tables(exe_path, type_cache, workers=workers)
                if hit:
                    print("[Types] Reused matching executable type tables from cache.")
            print(
                f"[Types] Current EXE mappings: {len(current_tables.extension_rows)} "
                f"filename {_plural(len(current_tables.extension_rows), 'rule')}, "
                f"{len(current_tables.native_types)} native cached "
                f"{_plural(len(current_tables.native_types), 'type')}"
            )
        except RepairError as exc:
            print_warning(
                f"Automatic EXE type extraction unavailable: {exc}",
                prefix="[Types]",
            )
    else:
        print_warning(
            "Warframe.x64.exe was not found; current-build EXE type extraction is unavailable.",
            prefix="[Types]",
        )

    patch_evidence = build_patch_type_evidence(
        observations,
        packages,
        current_tables,
    )
    print(
        f"[Types] Patch-local evidence: {patch_evidence.observations} observed "
        f"{_plural(patch_evidence.observations, 'object')}, "
        f"{len(patch_evidence.exact_types)} exact path "
        f"{_plural(len(patch_evidence.exact_types), 'mapping')}, "
        f"{len(patch_evidence.parent_types)} unambiguous parent "
        f"{_plural(len(patch_evidence.parent_types), 'mapping')}, "
        f"{len(patch_evidence.pattern_types)} unambiguous filename "
        f"{_plural(len(patch_evidence.pattern_types), 'pattern')}"
    )

    if current_tables is None:
        if patch_types_only:
            print(
                "[Types] Current EXE mappings are unavailable; patch-local evidence remains available."
            )
        else:
            print(
                "[Types] Current EXE mappings are unavailable; patch-local evidence and "
                "base Cache.Windows type hints remain available."
            )

    return TypeResolver(current_tables, packages, patch_evidence)

def b64m_encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii").rstrip("=").replace("/", "-")

def cache_name(
    path: str, type_id: int, b64m_hash: str, namespace: str
) -> str:
    return f"{namespace}{path}!{type_id:X}_{b64m_hash}"

def cdn_url(name: str) -> str:
    # Keep path separators and the CDN's "!" delimiter. "+" in the modified
    # base64 hash must be percent-encoded so it is not treated as a space.
    return CDN_BASE + urllib.parse.quote(name, safe="/!_-.,~")

def _cdn_path_parts(name: str) -> list[str]:
    parts = name.split("/")
    for part in parts:
        if (part in {"", ".", ".."} or part.endswith((" ", "."))
                or any(c in part for c in '<>:"\\|?*')
                or any(ord(c) < 32 or ord(c) == 127 for c in part)
                or is_windows_reserved_device_name(part)):
            raise RepairError(f"Unsafe CDN path generated: {name}")
        try:
            validate_windows_path_component(part)
        except ValueError as exc:
            raise RepairError(str(exc)) from exc
    return parts

def canonical_cdn_object_path(path: str) -> str | None:
    """Map URL-encoded CDN objects to their actual on-disk names."""
    if not path.startswith("/") or ("!" not in path and "%21" not in path):
        return None
    if "%" in path and re.search(r"%(?![0-9A-Fa-f]{2})", path):
        return None
    try:
        decoded = urllib.parse.unquote(path, errors="strict")
        if decoded.count("/") != path.count("/") or CDN_OBJECT_RE.fullmatch(decoded) is None:
            return None
        _cdn_path_parts(decoded[1:])
    except (UnicodeDecodeError, RepairError):
        return None
    return decoded

def b_cache_manifest_identity(path: str) -> tuple[str, str, str] | None:
    # Most requests are not manifests. Avoid revalidating their entire paths.
    if not path.startswith("/0/"):
        return None
    if "%" in path:
        path = canonical_cdn_object_path(path)
        if path is None:
            return None
    # Capture must detect transitions for manifest families the parser does
    # not yet understand, too (e.g. a future DirectX cache).
    match = re.fullmatch(r"/0/(B\.Cache\.[^/]+\.bin)!([0-9A-Fa-f]+)_([A-Za-z0-9+\-]+)", path)
    if match is None:
        return None
    return match.group(1), match.group(2).upper(), match.group(3)

def h_cache_manifest_type(path: str) -> str | None:
    if not path.startswith("/0/"):
        return None
    if "%" in path:
        path = canonical_cdn_object_path(path)
        if path is None:
            return None
    match = re.fullmatch(r"/0/H\.Cache\.bin!([0-9A-Fa-f]+)_[A-Za-z0-9+\-]+", path)
    return match.group(1).upper() if match is not None else None

def local_path(root: Path, name: str) -> Path:
    path = root.joinpath(*_cdn_path_parts(name))
    if not _io_path(path).resolve().is_relative_to(_io_path(root).resolve()):
        raise RepairError(f"CDN path escapes the content root: {name}")
    return _validate_windows_output_path(path, label="Output asset path")

def bundled_oodle_path() -> Path:
    return _io_path(_io_path(Path(__file__)).resolve()).parent / "tools" / OODLE_DLL_NAME

class Oodle:
    def __init__(self, *, parallel: bool = False):
        self._library = None
        self._path: Path | None = None
        self._parallel = parallel
        self._load_lock = threading.Lock()
        self._decompress_lock = threading.Lock()

    @property
    def path(self) -> Path | None:
        return self._path

    @staticmethod
    def _try_load(path: Path):
        library = ctypes.CDLL(str(path))
        function = library.OodleLZ_Decompress
        function.argtypes = [
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_size_t,
            ctypes.c_size_t,
            ctypes.c_size_t,
            ctypes.c_size_t,
            ctypes.c_size_t,
            ctypes.c_size_t,
            ctypes.c_int,
        ]
        function.restype = ctypes.c_ssize_t
        return library

    def _load(self):
        if self._library is not None:
            return self._library

        path = bundled_oodle_path()
        if not path.is_file():
            raise OodleRuntimeError(
                "Bundled Oodle runtime is missing: "
                f"{_display_path(path)}. Supply the matching Oodle DLL next to the tool or in its bundled runtime; "
                "the script does not download Oodle at runtime."
            )

        try:
            data = path.read_bytes()
        except OSError as exc:
            raise OodleRuntimeError(f"Could not read bundled Oodle runtime {_display_path(path)}: {exc}") from exc

        if len(data) != OODLE_X64_SIZE:
            raise OodleRuntimeError(
                "Bundled Oodle runtime has the wrong size: "
                f"{len(data)} bytes instead of {OODLE_X64_SIZE}: {_display_path(path)}"
            )

        actual_sha256 = hashlib.sha256(data).hexdigest()
        if actual_sha256 != OODLE_X64_SHA256:
            raise OodleRuntimeError(
                "Bundled Oodle runtime failed SHA-256 verification: "
                f"{actual_sha256}: {_display_path(path)}"
            )

        try:
            library = self._try_load(path)
        except (AttributeError, OSError) as exc:
            raise OodleRuntimeError(
                f"Could not load bundled Oodle runtime {_display_path(path)}: {exc}"
            ) from exc

        self._library = library
        self._path = path
        return library

    def _decompress_call(
        self,
        compressed: bytes | bytearray,
        output_size: int,
    ) -> tuple[bytes, int]:
        # The DLL is initialized only once. Independent decode calls use
        # separate source and destination buffers.
        library = self._library
        if library is None:
            with self._load_lock:
                library = self._load()
        function = library.OodleLZ_Decompress

        # Oodle treats its input as read-only and receives its explicit size.
        # Keep the owning Python object alive instead of duplicating the input.
        source = (
            ctypes.c_char_p(compressed)
            if isinstance(compressed, bytes)
            else (ctypes.c_char * len(compressed)).from_buffer(compressed)
        )
        destination = ctypes.create_string_buffer(output_size)
        result = int(
            function(
                ctypes.cast(source, ctypes.c_void_p),
                len(compressed),
                ctypes.cast(destination, ctypes.c_void_p),
                output_size,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 3,
            )
        )
        return destination.raw, result

    def decompress(self, compressed: bytes | bytearray, expected_size: int) -> bytes:
        # Independent native calls can overlap in multicore repair mode.
        # Direct/compatibility callers can retain serialized decoding.
        _check_cancelled()
        if self._parallel:
            raw, result = self._decompress_call(compressed, expected_size)
        else:
            with self._decompress_lock:
                _check_cancelled()
                raw, result = self._decompress_call(compressed, expected_size)
        _check_cancelled()
        if result != expected_size:
            raise RepairError(
                f"Oodle decompression returned {result} bytes; expected {expected_size}."
            )
        return raw[:expected_size]

def _chunk_header(
    data: bytes | bytearray | mmap.mmap,
    offset: int,
) -> tuple[int, int, int, int, int]:
    if offset + 9 > len(data):
        raise RepairError("Truncated SHCC chunk header.")
    chunk_type = data[offset]
    decompressed_size, compressed_size = struct.unpack_from("<II", data, offset + 1)
    payload_start = offset + 9
    payload_end = payload_start + compressed_size
    if payload_end > len(data):
        raise RepairError("Truncated SHCC chunk payload.")
    return chunk_type, decompressed_size, compressed_size, payload_start, payload_end

def _decompress_oodle_payload(
    payload: bytes | bytearray | memoryview,
    expected_size: int,
    oodle: Oodle,
    *,
    progress_name: str | None = None,
) -> bytes:
    output = bytearray()
    offset = 0

    progress = (
        DownloadProgress(progress_name, expected_size, label="Decompressing", show_after=0.15)
        if progress_name is not None and expected_size >= VERIFY_PROGRESS_MIN_BYTES
        else None
    )
    try:
        while len(output) < expected_size:
            _check_cancelled()
            if offset + 8 > len(payload):
                raise RepairError("Truncated Oodle block header.")

            num1, num2 = struct.unpack_from(">II", payload, offset)
            offset += 8
            if num1 >> 24 != 0x80 or (num2 & 0x0F) != 0x01:
                raise RepairError("Unexpected Oodle block header.")
            compressed_size = (num1 >> 2) & 0xFFFFFF
            decompressed_size = (num2 >> 5) & 0xFFFFFF

            if compressed_size <= 0 or decompressed_size <= 0:
                raise RepairError("Invalid Oodle block size.")
            if offset + compressed_size > len(payload):
                raise RepairError("Truncated Oodle block.")
            if decompressed_size > expected_size - len(output):
                raise RepairError("Oodle block exceeds remaining SHCC output.")
            block = bytes(payload[offset:offset + compressed_size])
            offset += compressed_size

            # Equal framed sizes mean raw storage, including in type-2 chunks.
            if compressed_size == decompressed_size:
                decoded = block
            elif block[0] == 0x8C:
                decoded = oodle.decompress(block, decompressed_size)
            else:
                raise RepairError("Unexpected Oodle block data.")
            if len(decoded) != decompressed_size:
                raise RepairError("Oodle block decompressed length mismatch.")
            if progress is not None:
                progress.update(decompressed_size)
            if not output and decompressed_size == expected_size and offset == len(payload):
                return decoded
            output.extend(decoded)
    finally:
        if progress is not None:
            progress.finish()

    if len(output) != expected_size:
        raise RepairError(
            f"Oodle chunk produced {len(output)} bytes; expected {expected_size}."
        )
    if offset != len(payload):
        remaining = len(payload) - offset
        suffix = "byte" if remaining == 1 else "bytes"
        raise RepairError(
            f"Unexpected {remaining} trailing {suffix} in Oodle chunk payload."
        )
    return bytes(output)

def _decode_chunk(
    data: bytes | bytearray | mmap.mmap,
    offset: int,
    oodle: Oodle,
    *,
    footer_offset: int | None = None,
    single_header: bool = False,
    progress_name: str | None = None,
) -> tuple[bytes | bytearray, int]:
    chunk_type, decompressed_size, compressed_size, start, end = _chunk_header(data, offset)
    if footer_offset is not None:
        if end > footer_offset:
            raise RepairError("SHCC header chunk overlaps the footer.")
        if single_header and end != footer_offset:
            if (footer_offset - end != len(SHCC_EMPTY_CHUNKS)
                    or data[end:footer_offset] != SHCC_EMPTY_CHUNKS):
                raise RepairError("Manifest is not a single-header SHCC object (unexpected trailing data).")
    if chunk_type == 0:
        if compressed_size != decompressed_size:
            raise RepairError("Invalid uncompressed SHCC chunk sizes.")
        return data[start:end], end
    if chunk_type == 2:
        with memoryview(data)[start:end] as payload:
            return _decompress_oodle_payload(payload, decompressed_size, oodle,
                                             progress_name=progress_name), end

    raise RepairError(f"Unsupported SHCC chunk type: {chunk_type}")

SHCC_PREAMBLE = b"SHCC\x1F\x00\x00\x00"
# The official H.Cache.bin has two absent chunk slots after its header, as also
# validated by Ninja Capture Tool. Reframed research manifests may omit them.
SHCC_EMPTY_CHUNKS = bytes.fromhex("00 FF FF FF FF 00 00 00 00 00 FF FF FF FF 00 00 00 00")

def _validate_container_crc(
    data: bytes | bytearray | mmap.mmap,
    *, progress_name: str | None = None, label: str = "SHCC",
) -> None:
    expected_crc = struct.unpack_from("<I", data, len(data) - 4)[0]
    actual_crc = crc32c(data, end=len(data) - 4, progress_name=progress_name)
    if actual_crc != expected_crc:
        raise RepairError(
            f"{label} CRC32C mismatch: expected 0x{expected_crc:08X}, got 0x{actual_crc:08X}."
        )

def h_cache_file_has_sane_structure(path: Path) -> bool:
    """Validate the bounded H.Cache container without decoding its payload."""
    try:
        with _io_path(path).open("rb") as stream:
            raw = stream.read(H_CACHE_MAX_RESPONSE_BYTES + 1)
        if len(raw) < 40 or len(raw) > H_CACHE_MAX_RESPONSE_BYTES or raw[:8] != SHCC_PREAMBLE:
            return False
        _, unpacked_size, packed_size, _, payload_end = _chunk_header(raw, 8)
        if not (unpacked_size and packed_size) or unpacked_size > H_CACHE_MAX_RESPONSE_BYTES:
            return False
        if raw[payload_end:-4] != SHCC_EMPTY_CHUNKS + b"\x52":
            return False
        _validate_container_crc(raw)
        return True
    except (OSError, RepairError):
        return False

def _unwrap_outer_compressed_shcc(
    data: bytes | bytearray | mmap.mmap,
    oodle: Oodle,
    *,
    progress_name: str | None = None,
) -> bytes:
    """Verify and unwrap the observed whole-object SHCC wrapper form.

    Observed B7 HDR and 8B WAV CDN samples store a raw-size field in the four bytes
    immediately before the 0x43 wrapper marker, followed by the wrapper CRC32C.
    Inner decompression remains strict; failures are reported with their exact
    verification stage.
    """
    if len(data) < 13 or data[-5] != 0x43:
        raise RepairError("Invalid outer-compressed SHCC footer.")
    _validate_container_crc(data, progress_name=progress_name, label="Outer SHCC")
    raw_size = struct.unpack_from("<I", data, len(data) - 9)[0]
    if raw_size < len(SHCC_PREAMBLE):
        raise RepairError(f"Invalid outer-compressed SHCC raw size: {raw_size}.")
    inner = oodle.decompress(data[:-9], raw_size)
    if not inner.startswith(SHCC_PREAMBLE):
        raise RepairError("Outer-compressed object did not unwrap to SHCC.")
    return inner

def shcc_header_and_hash(
    data: bytes | bytearray | mmap.mmap,
    oodle: Oodle,
    *,
    progress_name: str | None = None,
    verify_container_crc: bool = True,
    single_header: bool = False,
) -> tuple[bytes, bytes]:
    if len(data) < 17 or data[:8] != SHCC_PREAMBLE:
        raise RepairError("Not an SHCC object.")

    if verify_container_crc:
        # Direct SHCC objects use the ordinary 0x52 footer marker followed by
        # CRC32C. The separate observed 0x43 whole-object wrapper is handled
        # before this function and intentionally skips a second inner footer.
        if data[-5] != 0x52:
            raise RepairError(
                f"Invalid SHCC footer marker: expected 0x52, got 0x{data[-5]:02X}."
            )
        _validate_container_crc(data, progress_name=progress_name)

    header, _next_offset = _decode_chunk(
        data, 8, oodle,
        footer_offset=len(data) - 5 if verify_container_crc else None,
        single_header=single_header,
        progress_name=progress_name,
    )
    if len(header) < 16:
        raise RepairError("SHCC header chunk is too short.")
    return header, header[:16]

def validate_shcc(
    data: bytes | bytearray | mmap.mmap,
    expected_b64m_hash: str,
    oodle: Oodle,
    *,
    progress_name: str | None = None,
) -> None:
    _check_cancelled()
    outer_wrapped = data[:len(SHCC_PREAMBLE)] != SHCC_PREAMBLE
    if outer_wrapped:
        inner = _unwrap_outer_compressed_shcc(
            data,
            oodle,
            progress_name=progress_name,
        )
    else:
        inner = data

    # The observed 0x43 whole-object wrapper has its own CRC32C. Its decompressed
    # SHCC representation is not guaranteed to carry a second normal SHCC footer,
    # so validate the outer CRC plus the exact embedded manifest hash instead of
    # misreading trailing inner payload bytes as another CRC.
    _header, digest = shcc_header_and_hash(
        inner,
        oodle,
        progress_name=progress_name,
        verify_container_crc=not outer_wrapped,
    )
    actual_hash = b64m_encode(digest)
    if actual_hash != expected_b64m_hash:
        raise RepairError(
            f"SHCC hash mismatch: expected {expected_b64m_hash}, got {actual_hash}."
        )

def verify_shcc(
    data: bytes | bytearray | mmap.mmap,
    expected_b64m_hash: str,
    oodle: Oodle,
    *,
    progress_name: str | None = None,
) -> bool:
    try:
        validate_shcc(
            data,
            expected_b64m_hash,
            oodle,
            progress_name=progress_name,
        )
    except RepairError:
        return False
    return True

MANIFEST_SECTION_NAMES = ("service", "packed", "stripped")

def _manifest_header_version(header: bytes) -> int:
    if len(header) < 20:
        raise RepairError("Cache manifest header is too short.")
    return struct.unpack_from("<I", header, 16)[0]

def parse_manifest_header(header: bytes):
    # U44 Cache.bin/B.Cache manifest structure:
    #   embedded object hash[16], u32 version, then service/packed/stripped sections.
    # Every entry stores path, 16-byte target hash and a packed u32.
    # U43/U44 evidence establishes that bits 0..28 are the exact CDN byte size.
    # U43 ShrinesIntro.bk2 crosses 256 MiB and directly proves size bit 28; the
    # remaining high bits 29/30/31 correlate with H/B/F cache participation.
    #
    # All 38 directly decompressed U44.0.1/U44.0.2 manifests use version 14.
    # Treat a different value as a compatibility boundary instead of attempting
    # to interpret a future layout merely because its opening bytes still fit.
    version = _manifest_header_version(header)
    if version != SUPPORTED_MANIFEST_VERSION:
        raise UnsupportedManifestVersionError(
            f"Unsupported cache-manifest version {version}; "
            f"this repairer is validated for version {SUPPORTED_MANIFEST_VERSION}."
        )
    offset = 20

    for section in MANIFEST_SECTION_NAMES:
        if offset + 4 > len(header):
            raise RepairError(f"Truncated cache-manifest {section} section count.")
        count = struct.unpack_from("<I", header, offset)[0]
        offset += 4

        if count > 5_000_000:
            raise RepairError(
                f"Unreasonable cache-manifest {section} entry count: {count}."
            )

        for entry_index in range(count):
            if entry_index % 1024 == 0:
                _check_cancelled()
            if offset + 4 > len(header):
                raise RepairError("Truncated cache-manifest path length.")
            path_size = struct.unpack_from("<I", header, offset)[0]
            offset += 4

            required = path_size + 20
            if path_size <= 0 or offset + required > len(header):
                raise RepairError("Truncated cache-manifest entry.")

            raw_path = header[offset:offset + path_size]
            offset += path_size
            manifest_hash = header[offset:offset + 16]
            offset += 16
            info = struct.unpack_from("<I", header, offset)[0]
            offset += 4

            try:
                path = raw_path.decode("utf-8")
            except UnicodeDecodeError:
                path = raw_path.decode("latin-1")

            yield section, path, manifest_hash, info

    trailing = len(header) - offset
    if trailing:
        raise RepairError(
            f"Unexpected {trailing} trailing {_plural(trailing, 'byte')} in cache manifest."
        )

@dataclass(frozen=True, slots=True)
class HCacheIndex:
    version: int
    entries: dict[str, bytes]

@dataclass(frozen=True, slots=True)
class ManifestCoverageResult:
    manifests: list[tuple[Path, re.Match[str]]]
    state: str
    recovered: int = 0

    @property
    def verified(self) -> bool:
        return self.state in {"verified-complete", "verified-recovered"}

def parse_h_cache_header(header: bytes) -> HCacheIndex:
    # H.Cache.bin is the meta-manifest above the B.Cache families. Existing cache
    # tooling uses the same fixed 20-byte prefix followed by one or more groups
    # of path/hash records. Keep this parser structural rather than pinning its
    # version so older target captures can still use H.Cache.bin completion.
    if len(header) < 20:
        raise RepairError("H.Cache header is too short.")

    version = struct.unpack_from("<I", header, 16)[0]
    offset = 20
    entries: dict[str, bytes] = {}

    while offset < len(header):
        if offset + 4 > len(header):
            raise RepairError("Truncated H.Cache entry-group count.")
        count = struct.unpack_from("<I", header, offset)[0]
        offset += 4
        if count > 5_000_000:
            raise RepairError(f"Unreasonable H.Cache entry count: {count}.")

        for _ in range(count):
            if offset + 4 > len(header):
                raise RepairError("Truncated H.Cache path length.")
            path_size = struct.unpack_from("<I", header, offset)[0]
            offset += 4
            required = path_size + 20
            if path_size <= 0 or offset + required > len(header):
                raise RepairError("Truncated H.Cache entry.")

            raw_path = header[offset:offset + path_size]
            offset += path_size
            target_hash = header[offset:offset + 16]
            offset += 16
            # The final u32 is metadata that is not needed for B.Cache recovery.
            offset += 4

            try:
                logical_path = raw_path.decode("utf-8")
            except UnicodeDecodeError:
                logical_path = raw_path.decode("latin-1")
            if logical_path in entries:
                raise RepairError(f"Duplicate H.Cache entry: {logical_path}")
            entries[logical_path] = target_hash

    return HCacheIndex(version=version, entries=entries)

def _h_cache_b_cache_entries(index: HCacheIndex) -> dict[tuple[str, str | None], tuple[str, bytes]]:
    families: dict[tuple[str, str | None], tuple[str, bytes]] = {}
    for logical_path, target_hash in index.entries.items():
        match = H_CACHE_B_CACHE_RE.fullmatch(logical_path)
        if match is None:
            if logical_path.startswith("/B.Cache.") and logical_path.endswith(".bin"):
                raise RepairError(f"Unsupported B.Cache family listed by H.Cache: {logical_path}")
            continue
        identity = (match.group("kind"), match.group("suffix"))
        if identity in families:
            raise RepairError(
                "H.Cache contains multiple entries for the same B.Cache family: "
                f"{families[identity][0]} and {logical_path}."
            )
        families[identity] = (logical_path, target_hash)
    if not families:
        raise RepairError("H.Cache does not contain any supported B.Cache manifest entries.")
    return families

def h_cache_files(content_root: Path) -> list[tuple[Path, int]]:
    directory = content_root / "0"
    if not directory.is_dir():
        return []

    found: list[tuple[Path, int]] = []
    try:
        children = sorted(directory.iterdir(), key=lambda p: p.name.casefold())
    except OSError as exc:
        raise RepairError(f"Could not enumerate {directory}: {exc}") from exc

    for path in children:
        match = H_CACHE_FILE_RE.fullmatch(path.name)
        if match is not None and path.is_file():
            found.append((path, int(match.group("type"), 16)))
    return found

def _captured_manifest_metadata(
    manifests: list[tuple[Path, re.Match[str]]],
) -> tuple[set[int], dict[str, str]]:
    types: set[int] = set()
    hashes: dict[str, str] = {}
    for manifest_path, match in manifests:
        types.add(int(match.group("type"), 16))
        logical_path = "/" + manifest_path.name.split("!", 1)[0]
        hashes[logical_path] = match.group("hash")
    return types, hashes

def _h_cache_matches_captured(
    index: HCacheIndex,
    manifests: list[tuple[Path, re.Match[str]]],
) -> tuple[bool, str, int]:
    _types, captured = _captured_manifest_metadata(manifests)
    if not captured:
        return False, "no captured B.Cache manifests are available for comparison", 0

    b_cache_entries = _h_cache_b_cache_entries(index)
    by_path = {logical_path: target_hash for logical_path, target_hash in b_cache_entries.values()}
    matched = 0
    for logical_path, captured_hash in captured.items():
        target_hash = by_path.get(logical_path)
        if target_hash is None:
            return False, f"{logical_path} is not listed by H.Cache", matched
        h_cache_hash = b64m_encode(target_hash)
        if h_cache_hash != captured_hash:
            return (
                False,
                f"{logical_path} hash differs (captured {captured_hash}, H.Cache {h_cache_hash})",
                matched,
            )
        matched += 1
    return True, "", matched

def _h_cache_filename(manifest_type: int) -> str:
    return f"H.Cache.bin!{manifest_type:X}_{H_CACHE_SENTINEL_HASH}"

def _h_cache_origin_url(manifest_type: int) -> str:
    filename = urllib.parse.quote(_h_cache_filename(manifest_type), safe="!_-.,~")
    return H_CACHE_ORIGIN_BASE + filename

def _decode_h_cache_object(
    data: bytes | bytearray,
    oodle: Oodle,
    *,
    progress_name: str,
) -> HCacheIndex:
    if data[:8] == SHCC_PREAMBLE and len(data) >= 17:
        decoded_size = struct.unpack_from("<I", data, 9)[0]
        if decoded_size > H_CACHE_MAX_RESPONSE_BYTES:
            raise RepairError(f"H.Cache decoded header exceeds safe size limit of "
                              f"{_format_bytes(H_CACHE_MAX_RESPONSE_BYTES)}.")
    header, _ = shcc_header_and_hash(
        data, oodle, progress_name=progress_name, single_header=True
    )
    if not _manifest_header_self_hash(header):
        raise RepairError(
            "H.Cache embedded object hash does not match its decoded header payload."
        )
    return parse_h_cache_header(header)

def _download_official_h_cache(
    manifest_type: int,
    oodle: Oodle,
) -> tuple[bytes | bytearray | None, HCacheIndex | None, str | None, int | None]:
    filename = _h_cache_filename(manifest_type)
    url = _h_cache_origin_url(manifest_type)
    print(f"[H.Cache] Downloading: {url}")
    last_error: str | None = None
    last_status: int | None = None

    for attempt in range(1, HTTP_ATTEMPTS + 1):
        _check_cancelled()
        try:
            body, status = _curl_download_bytes(
                url,
                filename,
                max_bytes=H_CACHE_MAX_RESPONSE_BYTES,
            )
            last_status = status
            if status != 200:
                last_error = f"HTTP {status}"
                if status not in {408, 425, 429, 500, 502, 503, 504}:
                    break
            else:
                try:
                    index = _decode_h_cache_object(
                        body,
                        oodle,
                        progress_name=filename,
                    )
                except RepairError as exc:
                    last_error = f"verification failed: {_single_line_console_text(exc)}"
                else:
                    return body, index, None, 200
        except OSError as exc:
            last_status = None
            last_error = _single_line_console_text(exc)

        if attempt < HTTP_ATTEMPTS:
            print_retry(attempt + 1, last_error or "unknown download error", filename)
            time.sleep(0.5 * attempt)

    return None, None, last_error or "unknown download error", last_status

def _matching_h_cache_index(
    content_root: Path,
    manifests: list[tuple[Path, re.Match[str]]],
    oodle: Oodle,
) -> tuple[HCacheIndex, int] | None:
    manifest_types, _captured = _captured_manifest_metadata(manifests)

    if manifests:
        if len(manifest_types) != 1:
            print_warning(
                "Captured B.Cache manifests do not use one unambiguous manifest type; "
                "automatic H.Cache completion is skipped.",
                prefix="[H.Cache]",
            )
            return None
        manifest_type = next(iter(manifest_types))
        filename = _h_cache_filename(manifest_type)
        local = content_root / "0" / filename
    else:
        local_h_caches = h_cache_files(content_root)
        if len(local_h_caches) != 1:
            reason = (
                "no captured H.Cache is available"
                if not local_h_caches
                else "multiple captured H.Cache manifest types are present"
            )
            print_warning(
                f"No B.Cache manifests are available and {reason}; automatic manifest "
                "bootstrap cannot establish a target build.",
                prefix="[H.Cache]",
            )
            return None
        local, manifest_type = local_h_caches[0]
        filename = local.name

    if local.is_file():
        try:
            local_size = local.stat().st_size
            if local_size > H_CACHE_MAX_RESPONSE_BYTES:
                raise RepairError(
                    f"captured H.Cache exceeds safe size limit of "
                    f"{_format_bytes(H_CACHE_MAX_RESPONSE_BYTES)} "
                    f"({_format_bytes(local_size)})"
                )
            with local.open("rb") as stream:
                local_data = stream.read(H_CACHE_MAX_RESPONSE_BYTES + 1)
            if len(local_data) > H_CACHE_MAX_RESPONSE_BYTES:
                raise RepairError(
                    f"captured H.Cache exceeded safe size limit of "
                    f"{_format_bytes(H_CACHE_MAX_RESPONSE_BYTES)} while reading"
                )
            index = _decode_h_cache_object(
                local_data,
                oodle,
                progress_name=filename,
            )
        except (OSError, RepairError) as exc:
            if not manifests:
                print_warning(
                    f"Captured {filename} is unusable: {_single_line_console_text(exc)}; "
                    "without B.Cache overlap there is no safe target identity for an "
                    "official fallback.",
                    prefix="[H.Cache]",
                )
                return None
            print_warning(
                f"Captured {filename} is unusable: {_single_line_console_text(exc)}; "
                "trying the official DE copy.",
                prefix="[H.Cache]",
            )
        else:
            if not manifests:
                print(
                    f"[H.Cache] Captured {filename} accepted as the target meta-manifest; "
                    "no B.Cache manifests were captured for overlap comparison."
                )
                return index, manifest_type

            matches, reason, matched = _h_cache_matches_captured(index, manifests)
            if matches:
                print(
                    f"[H.Cache] Captured {filename} matches {matched}/{len(manifests)} "
                    "B.Cache manifests."
                )
                return index, manifest_type
            print_warning(
                f"Captured {filename} does not match this target: {reason}; "
                "trying the official DE copy.",
                prefix="[H.Cache]",
            )

    if not manifests:
        return None

    body, index, error, http_status = _download_official_h_cache(manifest_type, oodle)
    if body is None or index is None:
        http = f"HTTP {http_status}: " if http_status is not None else ""
        print_warning(
            f"Could not obtain official {filename}; automatic B.Cache completion is unavailable: "
            f"{http}{_single_line_console_text(error or 'unknown error')}",
            prefix="[H.Cache]",
        )
        return None

    matches, reason, matched = _h_cache_matches_captured(index, manifests)
    if not matches:
        print_warning(
            "Official H.Cache does not match the captured target; refusing to mix B.Cache "
            f"manifests from different builds: {reason}",
            prefix="[H.Cache]",
        )
        return None

    try:
        atomic_write(local, body, progress_label="Saving", display_name=filename)
    except (OSError, RepairError) as exc:
        raise RepairError(f"Could not save verified {filename}: {exc}") from exc

    print(
        f"[H.Cache] Official metadata matches {matched}/{len(manifests)} captured "
        "B.Cache manifests."
    )
    return index, manifest_type

def complete_target_manifests_from_h_cache(
    content_root: Path,
    manifests: list[tuple[Path, re.Match[str]]],
    oodle: Oodle,
    *,
    workers: int = 1,
) -> ManifestCoverageResult:
    matched = _matching_h_cache_index(content_root, manifests, oodle)
    if matched is None:
        print_warning(
            "Manifest coverage is unverified; repair can continue best-effort but cannot "
            "be reported as complete.",
            prefix="[H.Cache]",
        )
        return ManifestCoverageResult(manifests=manifests, state="unverified")

    index, manifest_type = matched
    expected_families = _h_cache_b_cache_entries(index)
    _types, captured_hashes = _captured_manifest_metadata(manifests)
    missing = [
        (logical_path, target_hash)
        for logical_path, target_hash in expected_families.values()
        if logical_path not in captured_hashes
    ]
    missing.sort(key=lambda item: item[0].casefold())

    main_hash = index.entries.get("/B.Cache.Windows.bin")
    if main_hash is not None:
        print(f"[H.Cache] Cache manifest hash: {b64m_encode(main_hash)}")
    print(
        f"[H.Cache] B.Cache coverage: {len(manifests)}/{len(expected_families)} present"
        + (f" | recovering {len(missing)} missing" if missing else " | complete")
    )

    def recover(item):
        logical_path, target_hash = item
        expected_hash = b64m_encode(target_hash)
        name = cache_name(logical_path, manifest_type, expected_hash, "0")
        return name, repair_object(
            content_root=content_root, name=name, expected_hash=expected_hash,
            oodle=oodle, label="Manifest",
        )

    results = _ordered_worker_map(recover, missing, min(workers, len(missing)))
    try:
        for name, (status, detail, http_status) in results:
            if status in {"present", "downloaded", "repaired"}:
                if status != "present":
                    action = "Repaired" if status == "repaired" else "Downloaded"
                    _worker_message(
                        f"{http_status_label(http_status or 200)} [H.Cache {action}] {name} | "
                        f"{_single_line_console_text(detail or 'DE CDN')}"
                    )
                continue
            raise RepairError(
                f"Could not recover target manifest {name}: "
                f"{_single_line_console_text(detail or 'unknown error')}"
            )
    finally:
        results.close()

    completed = manifest_files(content_root)
    completed_paths = {"/" + path.name.split("!", 1)[0] for path, _match in completed}
    expected_paths = {logical_path for logical_path, _hash in expected_families.values()}
    if completed_paths != expected_paths:
        missing_after = sorted(expected_paths - completed_paths)
        extra_after = sorted(completed_paths - expected_paths)
        detail: list[str] = []
        if missing_after:
            detail.append("missing " + ", ".join(missing_after))
        if extra_after:
            detail.append("unexpected " + ", ".join(extra_after))
        raise RepairError(
            "B.Cache manifest coverage still differs from verified H.Cache metadata: "
            + " | ".join(detail)
        )

    completed_types, _ = _captured_manifest_metadata(completed)
    if completed_types != {manifest_type}:
        raise RepairError("B.Cache manifest types changed during H.Cache.bin completion.")
    matches, reason, _ = _h_cache_matches_captured(index, completed)
    if not matches:
        raise RepairError(f"B.Cache manifest hashes changed during H.Cache.bin completion: {reason}")

    state = "verified-recovered" if missing else "verified-complete"
    if missing:
        print(f"[H.Cache] Manifest coverage: verified + recovered ({len(missing)} missing restored).")
    else:
        print("[H.Cache] Manifest coverage: verified + complete.")
    return ManifestCoverageResult(manifests=completed, state=state, recovered=len(missing))

def manifest_files(content_root: Path) -> list[tuple[Path, re.Match[str]]]:
    directory = content_root / "0"
    if not directory.is_dir():
        return []

    found: list[tuple[Path, re.Match[str]]] = []
    identities: dict[tuple[str, str | None], Path] = {}
    try:
        children = sorted(directory.iterdir(), key=lambda p: p.name.casefold())
    except OSError as exc:
        raise RepairError(f"Could not enumerate {directory}: {exc}") from exc

    for path in children:
        match = MANIFEST_RE.fullmatch(path.name)
        if match is None or not path.is_file():
            continue

        identity = (match.group("kind"), match.group("suffix"))
        previous = identities.get(identity)
        if previous is not None:
            raise RepairError(
                "Multiple target manifests were found for the same cache family: "
                f"{previous.name} and {path.name}. Remove stale manifests from older "
                "target builds before repairing this patch."
            )

        identities[identity] = path
        found.append((path, match))
    return found

def _stage_manifest_evidence(content_root: Path, *, staging_parent: Path | None = None) -> tuple[tempfile.TemporaryDirectory[str], Path]:
    staging = tempfile.TemporaryDirectory(prefix=".nct-manifests-", dir=staging_parent)
    staged_root = _io_path(Path(staging.name))
    source_directory = content_root / "0"
    staged_directory = staged_root / "0"
    staged_directory.mkdir(parents=True, exist_ok=True)

    try:
        if source_directory.is_dir():
            paths = [path for path in sorted(source_directory.iterdir(), key=lambda p: p.name.casefold())
                     if (MANIFEST_RE.fullmatch(path.name) is not None
                         or H_CACHE_FILE_RE.fullmatch(path.name) is not None) and path.is_file()]
            if paths:
                _require_free_space(staged_root, sum(path.stat().st_size for path in paths),
                                    "temporary manifest staging")
                progress = ActivityProgress("Staging manifests", len(paths))
                try:
                    for index, path in enumerate(paths, 1):
                        shutil.copy2(path, staged_directory / path.name)
                        progress.update(index, detail=path.name)
                finally:
                    progress.finish()
    except BaseException:
        staging.cleanup()
        raise

    return staging, staged_root

def resolve_content_root(target_root: Path) -> Path:
    candidates = (
        target_root / "OpenWF" / "Content",
        target_root / "OpenWF",
        target_root / "Content",
        target_root,
    )

    for candidate in candidates:
        if manifest_files(candidate):
            return candidate

    for candidate in candidates:
        if h_cache_files(candidate):
            return candidate

    expected = target_root / "OpenWF" / "Content" / "0"
    raise RepairError(
        "Could not find any B.Cache manifest objects or captured H.Cache metadata in a "
        "supported patch layout. "
        f"Expected them below something like: {_display_path(expected)}"
    )

def _require_pycurl():
    if _pycurl is None:
        raise RepairError(
            "PyCURL/libcurl is required for network downloads. Install the bundled "
            "requirements first: py -3.14 -m pip install -r requirements.txt"
        )
    return _pycurl

def _curl_for_thread():
    pycurl = _require_pycurl()
    handle = getattr(_CURL_LOCAL, "handle", None)
    if handle is None:
        handle = pycurl.Curl()
        _CURL_LOCAL.handle = handle
    return handle

def _curl_error_text(exc: BaseException) -> str:
    if len(getattr(exc, "args", ())) >= 2:
        return _single_line_console_text(exc.args[1])
    return _single_line_console_text(exc)

def _curl_download_bytes(
    url: str,
    display_name: str,
    *,
    max_bytes: int | None = None,
    overall_progress: OverallDownloadProgress | None = None,
    planned_size: int | None = None,
) -> tuple[bytearray, int]:
    _check_cancelled()
    pycurl = _require_pycurl()
    curl = _curl_for_thread()

    body = bytearray()
    response_status: int | None = None
    expected_size: int | None = None
    callback_error: OSError | None = None
    progress: DownloadProgress | None = None
    if overall_progress is not None:
        overall_progress.start_attempt(planned_size)

    def header_callback(raw: bytes) -> int:
        nonlocal response_status, expected_size, callback_error
        event = getattr(_WORKER_CONTEXT, "cancel_event", None)
        if event is not None and event.is_set():
            return 0
        line = raw.strip()
        status_match = _HTTP_STATUS_LINE_RE.match(line)
        if status_match is not None:
            response_status = int(status_match.group(1))
            expected_size = None
            return len(raw)

        if b":" in line:
            name, value = line.split(b":", 1)
            if name.strip().lower() == b"content-length":
                try:
                    candidate = int(value.strip())
                except ValueError:
                    candidate = None
                if candidate is not None and candidate >= 0:
                    expected_size = candidate
                    if (
                        response_status == 200
                        and max_bytes is not None
                        and expected_size > max_bytes
                    ):
                        callback_error = OSError(
                            f"response exceeds safe size limit of {_format_bytes(max_bytes)} "
                            f"(Content-Length: {_format_bytes(expected_size)})"
                        )
                        return 0
        return len(raw)

    def write_callback(chunk: bytes) -> int:
        nonlocal progress, callback_error
        event = getattr(_WORKER_CONTEXT, "cancel_event", None)
        if event is not None and event.is_set():
            return 0
        # Redirect/error response bodies are irrelevant to object verification and
        # must not distort aggregate CDN progress.
        if response_status != 200:
            return len(chunk)

        if max_bytes is not None and len(body) + len(chunk) > max_bytes:
            callback_error = OSError(
                f"response exceeded safe size limit of {_format_bytes(max_bytes)}"
            )
            return 0

        if progress is None and overall_progress is None:
            progress = DownloadProgress(display_name, expected_size)
        body.extend(chunk)
        if overall_progress is not None:
            overall_progress.update(len(chunk))
        else:
            assert progress is not None
            progress.update(len(chunk))
        return len(chunk)

    try:
        curl.setopt(pycurl.URL, url)
        curl.setopt(pycurl.HTTPGET, 1)
        curl.setopt(pycurl.USERAGENT, USER_AGENT)
        curl.setopt(pycurl.HTTPHEADER, ["Accept: */*"])
        curl.setopt(pycurl.FOLLOWLOCATION, 1)
        curl.setopt(pycurl.MAXREDIRS, HTTP_MAX_REDIRECTS)
        curl.setopt(pycurl.CONNECTTIMEOUT, HTTP_TIMEOUT)
        curl.setopt(pycurl.LOW_SPEED_LIMIT, 1)
        curl.setopt(pycurl.LOW_SPEED_TIME, HTTP_TIMEOUT)
        curl.setopt(pycurl.NOSIGNAL, 1)
        curl.setopt(pycurl.SSL_VERIFYPEER, 1)
        curl.setopt(pycurl.SSL_VERIFYHOST, 2)
        curl.setopt(pycurl.HEADERFUNCTION, header_callback)
        curl.setopt(pycurl.WRITEFUNCTION, write_callback)
        event = getattr(_WORKER_CONTEXT, "cancel_event", None)
        if event is not None:
            curl.setopt(pycurl.NOPROGRESS, 0)
            curl.setopt(
                pycurl.XFERINFOFUNCTION,
                lambda _download_total, _download_now, _upload_total, _upload_now: int(
                    event.is_set()
                ),
            )
        curl.perform()
        status = int(curl.getinfo(pycurl.RESPONSE_CODE) or response_status or 0)
    except pycurl.error as exc:
        _check_cancelled()
        if callback_error is not None:
            raise callback_error from exc
        raise OSError(f"libcurl: {_curl_error_text(exc)}") from exc
    finally:
        # Release transfer callbacks and their response buffers immediately.
        # curl_easy_reset retains the reusable connection/DNS/session caches.
        curl.reset()
        if overall_progress is not None:
            overall_progress.update(0, force=True)
        elif progress is not None:
            progress.update(0, force=True)
            progress.finish()

    _check_cancelled()
    if callback_error is not None:
        raise callback_error

    if status == 200 and expected_size is not None and len(body) != expected_size:
        raise OSError(
            f"incomplete response: expected {expected_size} bytes, received {len(body)}"
        )
    return body, status

def download_asset(
    url: str,
    *,
    display_name: str,
    expected_hash: str,
    oodle: Oodle,
    expected_size: int | None = None,
    overall_progress: OverallDownloadProgress | None = None,
) -> tuple[bytes | bytearray | None, str | None, int | None]:
    last_error: str | None = None
    last_status: int | None = None

    for attempt in range(1, HTTP_ATTEMPTS + 1):
        _check_cancelled()
        try:
            body, status = _curl_download_bytes(
                url,
                display_name,
                overall_progress=overall_progress,
                planned_size=expected_size,
            )
            last_status = status
            if status != 200:
                if overall_progress is not None:
                    overall_progress.rollback_attempt()
                last_error = f"HTTP {status}"
                if status not in {408, 425, 429, 500, 502, 503, 504}:
                    break
            else:
                try:
                    validate_shcc(
                        body,
                        expected_hash,
                        oodle,
                        progress_name=(
                            display_name if overall_progress is None else None
                        ),
                    )
                except OodleRuntimeError:
                    if overall_progress is not None:
                        overall_progress.rollback_attempt()
                    raise
                except RepairError as exc:
                    if overall_progress is not None:
                        overall_progress.rollback_attempt()
                    last_error = f"verification failed: {_single_line_console_text(exc)}"
                    del body
                else:
                    size_mismatch = (
                        expected_size is not None and len(body) != expected_size
                    )
                    if size_mismatch:
                        if overall_progress is not None:
                            with overall_progress.message_scope():
                                print_warning(
                                    f"Manifest CDN size for {display_name} was "
                                    f"{_format_bytes(expected_size or 0)}, but the verified response was "
                                    f"{_format_bytes(len(body))}; the total will be adjusted after saving.",
                                    prefix="[Saving]",
                                )
                        else:
                            print_warning(
                                f"Manifest CDN size for {display_name} was "
                                f"{_format_bytes(expected_size or 0)}, but the verified response was "
                                f"{_format_bytes(len(body))}.",
                                prefix="[Saving]",
                            )
                    return body, None, 200
                # A successful HTTP response can still be truncated/corrupted in a
                # way Content-Length does not expose. Retry the exact object before
                # declaring repair failure.

        except OSError as exc:
            if overall_progress is not None:
                overall_progress.rollback_attempt()
            last_status = None
            last_error = _single_line_console_text(exc)

        if attempt < HTTP_ATTEMPTS:
            if overall_progress is not None:
                with overall_progress.message_scope():
                    print_retry(attempt + 1, last_error or "unknown download error", display_name)
            else:
                print_retry(attempt + 1, last_error or "unknown download error", display_name)
            event = getattr(_WORKER_CONTEXT, "cancel_event", None)
            if event is not None:
                if event.wait(0.5 * attempt):
                    _check_cancelled()
            else:
                time.sleep(0.5 * attempt)

    return None, last_error or "unknown download error", last_status

def atomic_write(
    path: Path,
    data: bytes | bytearray | mmap.mmap,
    *,
    progress_label: str = "Saving",
    display_name: str | None = None,
    show_progress: bool = True,
) -> None:
    display = display_name or path.name
    path = _validate_windows_output_path(path, label="Output asset path")
    _ensure_directory_with_disk_wait(path.parent, display)

    # Keep enough free space for the complete same-volume temporary file plus a
    # small safety reserve. Waiting happens before the write and also after a real
    # ENOSPC/Windows disk-full error, so the already-verified in-memory asset can
    # be retried without another download.
    _wait_for_disk_space(path.parent, len(data), display)

    while True:
        _check_cancelled()
        temporary: Path | None = None
        progress: DownloadProgress | None = None
        try:
            try:
                fd, temp_name = tempfile.mkstemp(
                    prefix=".wfpr-",
                    suffix=".tmp",
                    dir=path.parent,
                )
            except OSError as exc:
                if not _is_disk_full_error(exc):
                    raise
                _wait_for_disk_space(path.parent, len(data), display)
                continue

            temporary = Path(temp_name)
            try:
                _validate_windows_output_path(
                    temporary,
                    label="Temporary output path",
                )
            except BaseException:
                try:
                    os.close(fd)
                except OSError:
                    pass
                try:
                    temporary.unlink(missing_ok=True)
                except OSError:
                    pass
                temporary = None
                raise
            if show_progress:
                progress = DownloadProgress(
                    display,
                    len(data),
                    label=progress_label,
                    # Do not flash a transient row for tiny writes that complete immediately.
                    show_after=0.15,
                )
            try:
                handle = os.fdopen(fd, "wb")
            except BaseException:
                os.close(fd)
                raise
            # fdopen now owns fd. Never close its old descriptor number again:
            # another download thread could already have reused that number.
            with handle, memoryview(data) as view:
                for offset in range(0, len(view), 1024 * 1024):
                    _check_cancelled()
                    with view[offset:offset + 1024 * 1024] as chunk:
                        written = handle.write(chunk)
                        if written != len(chunk):
                            raise OSError(
                                f"short write: expected {len(chunk)} bytes, wrote {written}"
                            )
                    if progress is not None:
                        progress.update(written)

            if progress is not None:
                progress.update(0, force=True)

            while True:
                _check_cancelled()
                try:
                    os.replace(temporary, path)
                    temporary = None
                    if progress is not None:
                        progress.finish(defer_flush=True)
                    return
                except OSError as exc:
                    if not _is_disk_full_error(exc):
                        raise
                    if progress is not None:
                        progress.finish()
                        progress = None
                    _wait_for_disk_space(path.parent, 0, display)
        except OSError as exc:
            if progress is not None:
                progress.finish()
                progress = None
            if temporary is not None:
                try:
                    temporary.unlink(missing_ok=True)
                    temporary = None
                except OSError:
                    pass
            if not _is_disk_full_error(exc):
                raise
            _wait_for_disk_space(path.parent, len(data), display)
            continue
        finally:
            if progress is not None:
                progress.finish()
            if temporary is not None:
                try:
                    temporary.unlink(missing_ok=True)
                except OSError:
                    pass

TOC_MAGIC = 0x1867C64E
TOC_VERSIONS = {16, 20}
TOC_ENTRY = struct.Struct("<qqiiii64s")

@dataclass(frozen=True, slots=True)
class CacheEntry:
    cache_path: Path
    logical_path: str
    offset: int
    compressed_len: int
    length: int

@dataclass(frozen=True, slots=True)
class ManifestAsset:
    namespace: str
    section: str
    logical_path: str
    manifest_hash: bytes
    info: int

    @property
    def hash_b64(self) -> str:
        return b64m_encode(self.manifest_hash)

    @property
    def key(self) -> ManifestAssetKey:
        return self.namespace, self.logical_path, self.hash_b64

    @property
    def cdn_size(self) -> int:
        return self.info & MANIFEST_INFO_SIZE_MASK

def _decode_toc_name(raw: bytes) -> str:
    raw = raw.split(b"\0", 1)[0]
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1")

def iter_toc_entries(toc_path: Path):
    try:
        data = toc_path.read_bytes()
    except OSError as exc:
        raise RepairError(f"Could not read {toc_path}: {exc}") from exc
    yield from _iter_toc_entries(toc_path, data)

def _iter_toc_entries(toc_path: Path, data: bytes):
    if len(data) < 8 or (len(data) - 8) % TOC_ENTRY.size != 0:
        raise RepairError(f"Unexpected TOC size: {toc_path}")

    magic, version = struct.unpack_from("<II", data, 0)
    if magic != TOC_MAGIC or version not in TOC_VERSIONS:
        raise RepairError(
            f"Unsupported TOC header in {toc_path.name}: "
            f"magic=0x{magic:08X}, version={version}"
        )

    # Parent indices refer to directory records only (root = 0), not to
    # preceding records. Collect them first, including forward references.
    records = memoryview(data)[8:]
    directory_records: list[tuple[int, str]] = [(0, "")]
    # Inspect only the offset in the first pass; avoid unpacking and allocating
    # every file name and record twice for large, mostly-file TOCs.
    read_offset = struct.Struct("<q").unpack_from
    unpack = TOC_ENTRY.unpack_from
    for offset in range(0, len(records), TOC_ENTRY.size):
        if offset % (TOC_ENTRY.size * 4096) == 0:
            _check_cancelled()
        if read_offset(records, offset)[0] == -1:
            _, _, _, _, _, parent_index, raw_name = unpack(records, offset)
            name = _decode_toc_name(raw_name)
            if not name:
                raise RepairError(f"Empty directory name in {toc_path.name}")
            directory_records.append((parent_index, name))

    directories: list[str | None] = [None] * len(directory_records)
    directories[0] = ""
    for index in range(1, len(directory_records)):
        if directories[index] is not None:
            continue
        pending: list[int] = []
        visiting: set[int] = set()
        current = index
        while directories[current] is None:
            if current in visiting:
                raise RepairError(f"Cyclic parent directory index {current} in {toc_path.name}")
            visiting.add(current)
            pending.append(current)
            parent_index = directory_records[current][0]
            if not 0 <= parent_index < len(directories):
                raise RepairError(f"Invalid parent directory index {parent_index} in {toc_path.name}")
            current = parent_index
        parent = directories[current]
        for current in reversed(pending):
            parent = f"{parent}/{directory_records[current][1]}"
            directories[current] = parent

    cache_path = toc_path.with_suffix(".cache")

    for index, (
        cache_offset, timestamp, compressed_len, length, _reserved,
        parent_dir_index, raw_name,
    ) in enumerate(TOC_ENTRY.iter_unpack(records)):
        if index % 4096 == 0:
            _check_cancelled()
        if cache_offset == -1 or timestamp == 0:
            # Directories were resolved in the first pass; deleted/duplicate
            # entries need not have usable live-file metadata.
            continue
        name = _decode_toc_name(raw_name)
        if not name:
            continue
        if parent_dir_index < 0 or parent_dir_index >= len(directories):
            raise RepairError(
                f"Invalid parent directory index {parent_dir_index} in {toc_path.name}"
            )

        parent = directories[parent_dir_index]
        logical_path = f"{parent}/{name}" if parent else f"/{name}"

        if cache_offset < 0:
            raise RepairError(
                f"Invalid negative cache offset {cache_offset} for {logical_path} "
                f"in {toc_path.name}"
            )
        if compressed_len < 0:
            raise RepairError(
                f"Invalid negative compressed length {compressed_len} for {logical_path} "
                f"in {toc_path.name}"
            )
        if length < 0:
            raise RepairError(
                f"Invalid negative decompressed length {length} for {logical_path} "
                f"in {toc_path.name}"
            )

        yield CacheEntry(
            cache_path=cache_path,
            logical_path=logical_path,
            offset=cache_offset,
            compressed_len=compressed_len,
            length=length,
        )

def find_cache_windows_dir(target_root: Path) -> Path | None:
    direct = target_root / "Cache.Windows"
    if direct.is_dir():
        return direct

    # Accept pointing directly at Cache.Windows too.
    if target_root.name.casefold() == "cache.windows" and target_root.is_dir():
        return target_root

    # Keep this bounded. The normal installation has Cache.Windows at root.
    try:
        for child in target_root.iterdir():
            if child.is_dir() and child.name.casefold() == "cache.windows":
                return child
    except OSError as exc:
        raise RepairError(f"Could not enumerate {target_root} while locating Cache.Windows: {exc}") from exc
    return None

def _warframe_block_lens(data: bytes | bytearray, offset: int) -> tuple[int, int]:
    if offset < 0 or offset + 8 > len(data):
        return 0, 0
    num1, num2 = struct.unpack_from(">II", data, offset)
    if num1 >> 24 != 0x80 or (num2 & 0x0F) != 0x01:
        return 0, 0
    return (num1 >> 2) & 0xFFFFFF, (num2 >> 5) & 0xFFFFFF

def _read_cache_entry_from_stream(entry: CacheEntry, file: BinaryIO, cache_size: int,
                                  *, max_bytes: int | None = None) -> bytes:
    if min(entry.offset, entry.compressed_len, entry.length) < 0:
        raise RepairError(f"Negative Cache.Windows entry field for {entry.logical_path}.")
    if entry.offset > cache_size or entry.compressed_len > cache_size - entry.offset:
        raise RepairError(
            f"Cache.Windows entry exceeds cache file bounds for {entry.logical_path}: "
            f"offset {entry.offset}, compressed length {entry.compressed_len}, "
            f"cache size {cache_size}: {entry.cache_path.name}"
        )
    size = entry.compressed_len if max_bytes is None else min(entry.compressed_len, max_bytes)
    file.seek(entry.offset)
    data = file.read(size)
    if len(data) != size:
        raise RepairError(
            f"Short read from {entry.cache_path.name}: "
            f"{len(data)} of {size} bytes."
        )
    return data

def read_cache_entry_raw(entry: CacheEntry) -> bytes:
    if min(entry.offset, entry.compressed_len, entry.length) < 0:
        raise RepairError(f"Negative Cache.Windows entry field for {entry.logical_path}.")
    if not entry.cache_path.is_file():
        raise RepairError(f"Matching cache file is missing: {entry.cache_path}")

    try:
        with entry.cache_path.open("rb") as file:
            return _read_cache_entry_from_stream(entry, file, os.fstat(file.fileno()).st_size)
    except OSError as exc:
        raise RepairError(f"Could not read {entry.cache_path}: {exc}") from exc

def decompress_cache_entry(entry: CacheEntry, oodle: Oodle) -> bytes:
    return _decode_cache_entry(entry, read_cache_entry_raw(entry), oodle)

def _decode_cache_entry(
    entry: CacheEntry, raw: bytes, oodle: Oodle, *, progress_name: str | None = None,
) -> bytes:
    if min(entry.offset, entry.compressed_len, entry.length) < 0:
        raise RepairError(f"Negative Cache.Windows entry field for {entry.logical_path}.")
    if len(raw) != entry.compressed_len:
        raise RepairError("Cache.Windows raw entry length mismatch.")
    if entry.compressed_len == entry.length:
        return raw

    output = bytearray()
    pos = 0

    progress = (
        DownloadProgress(progress_name, entry.length, label="Decompressing", show_after=0.15)
        if progress_name is not None and entry.length >= VERIFY_PROGRESS_MIN_BYTES
        else None
    )
    try:
        while len(output) < entry.length:
            _check_cancelled()
            compressed_len, decompressed_len = _warframe_block_lens(raw, pos)

            if compressed_len == 0 and decompressed_len == 0:
                # An unframed entry may be one block; never restart an entry after
                # consuming a valid frame.
                if pos != 0:
                    raise RepairError("Truncated or invalid subsequent Cache.Windows block header.")
                compressed_len = entry.compressed_len
                decompressed_len = entry.length
                block_start = 0
                pos = len(raw)
            else:
                block_start = pos + 8
                block_end = block_start + compressed_len
                if block_end > len(raw):
                    raise RepairError("Truncated Cache.Windows compressed block.")
                pos = block_end

            if decompressed_len <= 0 or decompressed_len > entry.length - len(output):
                raise RepairError("Invalid Cache.Windows decompressed block length.")
            block = raw[block_start:block_start + compressed_len]
            if not block:
                raise RepairError("Empty Cache.Windows compressed block.")

            # Equal framed block sizes mean the block is stored raw.
            if compressed_len == decompressed_len:
                decompressed = bytes(block)
            elif block[0] == 0x8C:
                decompressed = oodle.decompress(block, decompressed_len)
            else:
                raise RepairError(
                    f"Unsupported Cache.Windows compression format for {entry.logical_path}: "
                    f"compressed block starts with 0x{block[0]:02X}; "
                    "the tested modern format is raw/stored or Oodle (0x8C)."
                )

            if len(decompressed) != decompressed_len:
                raise RepairError("Cache.Windows block decompressed length mismatch.")
            if progress is not None:
                progress.update(decompressed_len)
            if len(output) + decompressed_len == entry.length and pos != len(raw):
                raise RepairError("Unexpected trailing bytes in Cache.Windows compressed entry.")
            if not output and decompressed_len == entry.length:
                return decompressed
            output.extend(decompressed)

            if compressed_len == entry.compressed_len and block_start == 0:
                break
    finally:
        if progress is not None:
            progress.finish()

    if len(output) != entry.length:
        raise RepairError(
            f"Cache.Windows entry produced {len(output)} bytes; expected {entry.length}."
        )
    if pos != len(raw):
        raise RepairError("Unexpected trailing bytes in Cache.Windows compressed entry.")
    return bytes(output)

def parse_common_header(data: bytes) -> tuple[bytes, int]:
    if len(data) < 24:
        raise RepairError("CommonHeader is too short.")

    header_hash = data[:16]
    offset = 16

    source_path_count = struct.unpack_from("<I", data, offset)[0]
    offset += 4
    if source_path_count > 3000:
        raise RepairError(f"Unreasonable CommonHeader source path count: {source_path_count}")

    for _ in range(source_path_count):
        if offset + 4 > len(data):
            raise RepairError("Truncated CommonHeader source-path length.")
        path_len = struct.unpack_from("<I", data, offset)[0]
        offset += 4
        if path_len > 200 or offset + path_len > len(data):
            raise RepairError("Invalid CommonHeader source path.")
        offset += path_len

    if offset + 4 > len(data):
        raise RepairError("Truncated CommonHeader attribute length.")
    attribute_len = struct.unpack_from("<I", data, offset)[0]
    offset += 4
    if offset + attribute_len > len(data):
        raise RepairError("Truncated CommonHeader attributes.")
    offset += attribute_len

    if attribute_len > 0:
        if offset >= len(data):
            raise RepairError("Truncated CommonHeader attribute terminator.")
        offset += 1

    if offset + 4 > len(data):
        raise RepairError("Truncated CommonHeader type.")
    type_id = struct.unpack_from("<I", data, offset)[0] & 0xFFFF
    return header_hash, type_id

def _make_crc32c_table() -> tuple[int, ...]:
    polynomial = 0x82F63B78
    table: list[int] = []
    for value in range(256):
        crc = value
        for _ in range(8):
            crc = (crc >> 1) ^ (polynomial if (crc & 1) else 0)
        table.append(crc)
    return tuple(table)

CRC32C_TABLE = _make_crc32c_table()

def _native_crc32c_available() -> bool:
    return (
        _google_crc32c is not None
        and getattr(_google_crc32c, "implementation", None) == "c"
    )

def crc32c(
    data: bytes | bytearray | mmap.mmap,
    *,
    end: int | None = None,
    progress_name: str | None = None,
) -> int:
    limit = len(data) if end is None else max(0, min(len(data), end))
    progress = (
        DownloadProgress(
            progress_name,
            limit,
            label="Verifying",
            show_after=0.25,
        )
        if progress_name is not None and limit >= VERIFY_PROGRESS_MIN_BYTES
        else None
    )
    try:
        if _native_crc32c_available():
            checksum = _google_crc32c.Checksum()
            # mmap slices are already bytes; do not retain an exported view
            # that could prevent closing the mapping on cancellation.
            source = memoryview(data) if isinstance(data, bytearray) else data
            for start in range(0, limit, 1024 * 1024):
                _check_cancelled()
                stop = min(limit, start + 1024 * 1024)
                checksum.update(bytes(source[start:stop]))
                if progress is not None:
                    progress.update(stop - start)
            return int.from_bytes(checksum.digest(), "big")

        crc = 0xFFFFFFFF
        table = CRC32C_TABLE
        for start in range(0, limit, 1024 * 1024):
            _check_cancelled()
            stop = min(limit, start + 1024 * 1024)
            for byte in data[start:stop]:
                crc = table[(crc ^ byte) & 0xFF] ^ (crc >> 8)
            if progress is not None:
                progress.update(stop - start)
        return (~crc) & 0xFFFFFFFF
    finally:
        if progress is not None:
            progress.finish()

def _cache_namespace_from_package(package: str) -> str:
    lower = package.casefold()
    if lower.endswith("dx11"):
        return "9"
    if lower.endswith("dx12"):
        return "A"
    language = re.search(r"(_[a-z]{2,3})$", lower)
    if language is not None:
        return "0" + language.group(1)
    return "0"

def _base_h_toc_files(cache_dir: Path) -> list[Path]:
    try:
        return sorted(
            (
                path
                for path in cache_dir.iterdir()
                if path.name.startswith("H.")
                and path.name.casefold().endswith(".toc")
                and path.name[2:-4]
                and path.is_file()
            ),
            key=lambda path: (path.name.casefold(), path.name),
        )
    except OSError as exc:
        raise RepairError(
            f"Could not enumerate base H TOCs in {cache_dir}: {exc}"
        ) from exc

def base_toc_fingerprint(cache_dir: Path) -> str:
    """SHA-256 of named original-base H TOCs, independent of timestamps or directory."""
    toc_files = _base_h_toc_files(cache_dir)
    if not toc_files:
        raise RepairError(f"No base H TOCs to fingerprint: {cache_dir}")
    digest = hashlib.sha256()
    digest.update(b"WFPR H.TOC fingerprint v1\0")
    try:
        sizes = [(path, path.stat().st_size) for path in toc_files]
    except OSError as exc:
        raise RepairError(f"Could not inspect original-base TOCs: {exc}") from exc
    progress = DownloadProgress("H.TOC files", sum(size for _, size in sizes),
                                label="Fingerprinting base", show_after=0.15)
    buffer = bytearray(1024 * 1024)
    view = memoryview(buffer)
    try:
        for path, size in sizes:
            name = path.name.encode("utf-8")
            digest.update(struct.pack("<I", len(name)))
            digest.update(name)
            digest.update(struct.pack("<Q", size))
            read = 0
            try:
                with path.open("rb") as source:
                    while count := source.readinto(buffer):
                        digest.update(view[:count])
                        read += count
                        progress.update(count)
                if read != size:
                    raise RepairError(f"Original-base TOC changed size while fingerprinting: {path}")
            except OSError as exc:
                raise RepairError(f"Could not fingerprint original-base TOC {path}: {exc}") from exc
    finally:
        progress.finish()
    return digest.hexdigest()

# CommonHeader normally fits in a small prefix of the installed H payload.
_BASE_HEADER_PREFIX_BYTES = 4096
_BASE_HEADER_PREFIX_MIN_BYTES = 64 * 1024

def _decode_base_header(entry: CacheEntry, raw: bytes, oodle: Oodle) -> bytes:
    # The reader may return a validated metadata prefix for uncompressed H entries.
    return raw if entry.compressed_len == entry.length else _decode_cache_entry(entry, raw, oodle)

class BaseHeaderCache:
    def __init__(
        self,
        cache_dir: Path,
        target_keys: set[tuple[str, str]],
        oodle: Oodle,
        *,
        workers: int = 1,
    ):
        self.cache_dir = cache_dir
        self.oodle = oodle
        self.entries: dict[tuple[str, str], CacheEntry | list[CacheEntry]] = {}
        self.scan_errors: dict[str, list[str]] = defaultdict(list)
        self.read_errors: Counter[tuple[str, str]] = Counter()
        self.type_hint_errors: Counter[tuple[str, str]] = Counter()
        self._stream: BinaryIO | None = None
        self._stream_path: Path | None = None
        self._stream_size = 0
        self._unreadable_archives: dict[Path, str] = {}

        if target_keys:
            self._scan(target_keys, workers)

    def _scan(self, target_keys: set[tuple[str, str]], workers: int = 1) -> None:
        toc_files = _base_h_toc_files(self.cache_dir)
        if not toc_files:
            raise RepairError(
                f"Base Cache.Windows contains no usable H.<package>.toc files: {self.cache_dir}"
            )

        target_namespaces = {namespace for namespace, _logical_path in target_keys}
        if workers > 1:
            self._scan_parallel(toc_files, target_namespaces, target_keys, workers)
            return
        progress = ActivityProgress("Scanning base")
        scanned_entries = 0
        matched_entries = 0
        try:
            for toc_index, toc_path in enumerate(toc_files, 1):
                package = toc_path.name[2:-4]
                namespace = _cache_namespace_from_package(package)
                if namespace not in target_namespaces:
                    continue
                try:
                    for entry in iter_toc_entries(toc_path):
                        scanned_entries += 1
                        key = (namespace, entry.logical_path)
                        if key in target_keys:
                            previous = self.entries.setdefault(key, entry)
                            if previous is not entry:
                                if isinstance(previous, list):
                                    previous.append(entry)
                                else:
                                    self.entries[key] = [previous, entry]
                            matched_entries += 1
                        if scanned_entries == 1 or scanned_entries % 512 == 0:
                            progress.update(
                                scanned_entries,
                                extra=(
                                    f"{toc_index}/{len(toc_files)} TOCs | "
                                    f"{matched_entries} matches"
                                ),
                                detail=toc_path.name,
                            )
                except RepairError as exc:
                    self.scan_errors[namespace].append(str(exc))
        finally:
            progress.finish()

    def _scan_parallel(self, toc_files, target_namespaces, target_keys, workers):
        def read_tocs():
            for path in toc_files:
                namespace = _cache_namespace_from_package(path.name[2:-4])
                if namespace not in target_namespaces:
                    continue
                try:
                    data = path.read_bytes()
                except OSError as exc:
                    yield path, namespace, None, f"Could not read {path}: {exc}"
                else:
                    yield path, namespace, data, None

        def parse(item):
            path, namespace, data, error = item
            matches = []
            scanned = 0
            if data is not None:
                try:
                    for entry in _iter_toc_entries(path, data):
                        scanned += 1
                        if (namespace, entry.logical_path) in target_keys:
                            matches.append(entry)
                except RepairError as exc:
                    error = str(exc)
            return path, namespace, scanned, matches, error

        results = _ordered_worker_map(parse, read_tocs(), min(workers, len(toc_files)))
        progress = ActivityProgress("Scanning base")
        scanned_entries = matched_entries = 0
        try:
            for path, namespace, scanned, matches, error in results:
                for entry in matches:
                    key = (namespace, entry.logical_path)
                    previous = self.entries.setdefault(key, entry)
                    if previous is not entry:
                        if isinstance(previous, list):
                            previous.append(entry)
                        else:
                            self.entries[key] = [previous, entry]
                if error is not None:
                    self.scan_errors[namespace].append(error)
                scanned_entries += scanned
                matched_entries += len(matches)
                progress.update(scanned_entries, extra=f"{matched_entries} matches", detail=path.name)
        finally:
            results.close()
            progress.finish()

    def read_order(self, asset: ManifestAsset) -> tuple[str, int, str, str]:
        entries = self.entries.get((asset.namespace, asset.logical_path))
        if entries is not None:
            first = entries[0] if isinstance(entries, list) else entries
            return first.cache_path.name, first.offset, asset.namespace, asset.logical_path
        return "", 0, asset.namespace, asset.logical_path

    def close(self) -> None:
        if self._stream is not None:
            self._stream.close()
        self._stream = None
        self._stream_path = None

    def _read_raw_header(self, entry: CacheEntry) -> bytes:
        if self._stream_path != entry.cache_path:
            self.close()
            try:
                self._stream = entry.cache_path.open("rb")
                self._stream_size = os.fstat(self._stream.fileno()).st_size
                self._stream_path = entry.cache_path
            except OSError as exc:
                self.close()
                # Archive-level access failures affect every entry in this
                # immutable base. Don't repeatedly reopen an inaccessible file.
                reason = f"Could not read {entry.cache_path}: {exc}"
                self._unreadable_archives[entry.cache_path] = reason
                raise RepairError(reason) from exc
        assert self._stream is not None
        try:
            if entry.compressed_len == entry.length and entry.length >= _BASE_HEADER_PREFIX_MIN_BYTES:
                prefix = _read_cache_entry_from_stream(
                    entry, self._stream, self._stream_size, max_bytes=_BASE_HEADER_PREFIX_BYTES
                )
                try:
                    parse_common_header(prefix)
                except RepairError:
                    # Long/opaque headers need the existing full-read path.
                    pass
                else:
                    return prefix
            return _read_cache_entry_from_stream(entry, self._stream, self._stream_size)
        except OSError as exc:
            self.close()
            # A failed read can be entry-specific; don't poison the archive.
            raise RepairError(f"Could not read {entry.cache_path}: {exc}") from exc

    def _read_header(self, entry: CacheEntry) -> bytes:
        return _decode_base_header(entry, self._read_raw_header(entry), self.oodle)

    def read_header_data(self, namespace: str, logical_path: str):
        entries = self.entries.get((namespace, logical_path))
        data = []
        incomplete = False
        if entries is not None:
            for entry in entries if isinstance(entries, list) else (entries,):
                reason = self._unreadable_archives.get(entry.cache_path)
                if reason is None:
                    try:
                        data.append((entry, self._read_raw_header(entry)))
                        continue
                    except RepairError as exc:
                        reason = _single_line_console_text(exc)
                self.read_errors[(entry.cache_path.name, reason)] += 1
                incomplete = True
        return data, incomplete

    def parallel_metadata(self, ordered_assets, workers: int):
        # Keep a single ordered reader; only decompression and metadata parsing
        # are pipelined. Bound pending batches by both group count and byte size.
        def batches():
            batch = []
            size = 0
            for key, group in groupby(ordered_assets, key=lambda a: (a.namespace, a.logical_path)):
                data, incomplete = self.read_header_data(*key)
                weight = sum(len(raw) + (max(0, entry.length) if entry.compressed_len != entry.length else 0)
                             for entry, raw in data)
                if batch and (len(batch) >= 128 or size + weight > 2 * 1024 * 1024):
                    yield batch
                    batch = []
                    size = 0
                batch.append((list(group), data, incomplete or self.namespace_has_scan_errors(key[0])))
                size += weight
            if batch:
                yield batch

        def decode(batch):
            result = []
            errors = Counter()
            type_errors = Counter()
            for group, data, incomplete in batch:
                _check_cancelled()
                metadata = []
                for entry, raw in data:
                    try:
                        header = _decode_base_header(entry, raw, self.oodle)
                        if len(header) < 16:
                            raise RepairError("CommonHeader is too short to contain the manifest hash.")
                    except RepairError as exc:
                        errors[(entry.cache_path.name, _single_line_console_text(exc))] += 1
                        incomplete = True
                        continue
                    type_id = None
                    try:
                        _, type_id = parse_common_header(header)
                    except RepairError as exc:
                        type_errors[(entry.cache_path.name, _single_line_console_text(exc))] += 1
                    metadata.append((header[:16], type_id, entry))
                result.append((group, metadata, incomplete))
            return result, errors, type_errors

        results = _ordered_worker_map(decode, batches(), workers)
        try:
            for result, errors, type_errors in results:
                self.read_errors.update(errors)
                self.type_hint_errors.update(type_errors)
                yield from result
        finally:
            results.close()

    def common_header_metadata(
        self,
        namespace: str,
        logical_path: str,
    ) -> tuple[list[tuple[bytes, int | None, CacheEntry]], bool]:
        result: list[tuple[bytes, int | None, CacheEntry]] = []
        had_read_error = False
        entries = self.entries.get((namespace, logical_path))
        if entries is None:
            return result, had_read_error
        for entry in entries if isinstance(entries, list) else (entries,):
            # The original base must remain unchanged during comparison.
            if self._unreadable_archives:
                reason = self._unreadable_archives.get(entry.cache_path)
                if reason is not None:
                    had_read_error = True
                    self.read_errors[(entry.cache_path.name, reason)] += 1
                    continue
            try:
                header = self._read_header(entry)
            except RepairError as exc:
                had_read_error = True
                reason = _single_line_console_text(exc)
                self.read_errors[(entry.cache_path.name, reason)] += 1
                continue

            if len(header) < 16:
                had_read_error = True
                reason = "CommonHeader is too short to contain the manifest hash."
                self.read_errors[(entry.cache_path.name, reason)] += 1
                continue

            header_hash = header[:16]
            type_id: int | None = None
            try:
                _parsed_hash, type_id = parse_common_header(header)
            except RepairError as exc:
                reason = _single_line_console_text(exc)
                self.type_hint_errors[(entry.cache_path.name, reason)] += 1

            result.append((header_hash, type_id, entry))
        return result, had_read_error

    def namespace_has_scan_errors(self, namespace: str) -> bool:
        return bool(self.scan_errors.get(namespace))

    def print_read_error_summary(self, *, limit: int = 5) -> None:
        total = sum(self.read_errors.values())
        if not total:
            return
        verb = "was" if total == 1 else "were"
        print_warning(
            f"{total} base CommonHeader {_plural(total, 'read/decompression failure')} {verb} encountered.",
            prefix="[Base]",
        )
        for (cache_name, reason), count in self.read_errors.most_common(limit):
            print(f"[Base]   {count}x {cache_name} | {reason}")
        remaining = len(self.read_errors) - limit
        if remaining > 0:
            print(
                f"[Base]   ... {remaining} additional "
                f"{_plural(remaining, 'failure kind')}"
            )

    def print_type_hint_notice(self) -> None:
        total = sum(self.type_hint_errors.values())
        if total:
            print(
                f"[Base] Optional H-cache type hints unavailable for {total} "
                f"{_plural(total, 'entry', 'entries')}; hashes still usable."
            )

def _file_signature(info: os.stat_result) -> tuple[int, int, int, int, int]:
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns

@dataclass(frozen=True, slots=True)
class RejectedLocalObject:
    signature: tuple[int, int, int, int, int]
    reason: str

def _rejected_local_reason(rejected: dict[Path, RejectedLocalObject] | None,
                           path: Path) -> str | None:
    if rejected and (check := rejected.get(path)) is not None:
        try:
            # Compare two opened-file snapshots. Windows path.stat() and fstat()
            # can expose different file IDs/metadata even for the same file.
            with path.open("rb") as stream:
                if _file_signature(os.fstat(stream.fileno())) == check.signature:
                    return check.reason
        except OSError:
            pass
    return None

@contextmanager
def _local_object_data(path: Path, *, include_stat: bool = False):
    """Read or map an existing object, optionally with its opened-file identity."""
    with path.open("rb") as stream:
        info = os.fstat(stream.fileno())
        if info.st_size >= VERIFY_PROGRESS_MIN_BYTES:
            try:
                mapped = mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ)
            except (OSError, ValueError):
                pass
            else:
                with mapped:
                    yield (mapped, info) if include_stat else mapped
                return
        data = stream.read()
        yield (data, info) if include_stat else data

@contextmanager
def _preflight_local_object(path: Path, expected_hash: str, oodle: Oodle,
                            rejected: dict[Path, RejectedLocalObject] | None):
    with _local_object_data(path, include_stat=True) as (data, info):
        try:
            validate_shcc(data, expected_hash, oodle)
        except RepairError as exc:
            if rejected is not None:
                rejected[path] = RejectedLocalObject(_file_signature(info), _single_line_console_text(exc))
            yield None
        else:
            yield data

def repair_object(
    *,
    content_root: Path,
    name: str,
    expected_hash: str,
    oodle: Oodle,
    label: str,
    expected_size: int | None = None,
    overall_progress: OverallDownloadProgress | None = None,
    invalid_exact: tuple[Path, str] | None = None,
    rejected: dict[Path, RejectedLocalObject] | None = None,
) -> tuple[str, str | None, int | None]:
    try:
        destination = local_path(content_root, name)
    except RepairError as exc:
        return "failed", _single_line_console_text(exc), None
    existed = destination.is_file()

    invalid_reason = (
        invalid_exact[1]
        if invalid_exact is not None and destination == invalid_exact[0]
        else _rejected_local_reason(rejected, destination)
    )
    if existed and invalid_reason is not None:
        message = f"[{label} repairing] Existing asset is invalid: {name} | {invalid_reason}"
        if overall_progress is not None:
            with overall_progress.message_scope():
                print(message)
        else:
            _worker_message(message)
    elif existed:
        try:
            with _local_object_data(destination) as existing:
                validate_shcc(
                    existing, expected_hash, oodle,
                    progress_name=name if overall_progress is None else None,
                )
        except (OSError, RepairError) as exc:
            if isinstance(exc, OSError):
                message = f"[{label} check failed] {name} | {_single_line_console_text(exc)}"
            else:
                message = (f"[{label} repairing] Existing asset is invalid: {name} | "
                           f"{_single_line_console_text(exc)}")
            if overall_progress is not None:
                with overall_progress.message_scope():
                    print(message)
            else:
                _worker_message(message)
        else:
            return "present", None, None
        finally:
            # Release small read buffers before fetching any replacement.
            existing = None

    saved = False
    try:
        body, error, http_status = download_asset(
            cdn_url(name),
            display_name=name,
            expected_hash=expected_hash,
            oodle=oodle,
            expected_size=expected_size,
            overall_progress=overall_progress,
        )
        if body is None:
            return "failed", error or "downloaded object verification failed", http_status

        try:
            atomic_write(
                destination,
                body,
                progress_label="Saving",
                display_name=name,
                show_progress=overall_progress is None,
            )
        except (OSError, RepairError) as exc:
            return "failed", f"could not save downloaded asset: {_single_line_console_text(exc)}", http_status
        if overall_progress is not None:
            overall_progress.commit_attempt(len(body))
        saved = True
        return ("repaired" if existed else "downloaded"), "CDN", http_status
    finally:
        if overall_progress is not None and not saved:
            overall_progress.rollback_attempt()

def extract_openwf_missing_objects(log_path: Path) -> tuple[list[str], int, bool]:
    # Keep only unique requests, not the full trace or a second split-lines
    # copy. Reset ordered current-session requests at each session boundary.
    all_objects: set[str] = set()
    current_objects: dict[str, None] = {}
    session_found = False
    progress = ActivityProgress("Scanning OpenWF log")
    try:
        with log_path.open("r", encoding="utf-8", errors="replace") as log:
            for index, line in enumerate(log, 1):
                if "Using log file:" in line:
                    current_objects.clear()
                    session_found = True
                match = OPENWF_404_RE.search(line)
                if match is not None:
                    path = canonical_cdn_object_path(match.group("path").partition("?")[0])
                    if path is not None:
                        all_objects.add(path)
                        if session_found:
                            current_objects[path] = None
                if index % 4096 == 0:
                    progress.update(index, extra=f"{len(current_objects)} current 404s")
    except OSError as exc:
        raise RepairError(f"Could not read OpenWF trace log {log_path}: {exc}") from exc
    finally:
        progress.finish()

    return list(current_objects), len(all_objects) - len(current_objects), session_found

@dataclass(frozen=True, slots=True)
class PackagesParentIndex:
    version: int
    entity_count: int
    parents: dict[str, str]
    layout: str
    directory_blocks: int = 0

def extract_packages_from_cache(root: Path, oodle: Oodle) -> tuple[CacheEntry, bytes]:
    """Read the exact root Packages.bin H-cache entry without altering the installation."""
    cache_dir = find_cache_windows_dir(root)
    if cache_dir is None:
        raise RepairError(f"No Cache.Windows directory found in {root}.")
    tocs = _base_h_toc_files(cache_dir)
    if not tocs:
        raise RepairError(f"No H TOCs found in {cache_dir}.")
    matches: list[CacheEntry] = []
    progress = ActivityProgress("Scanning Packages")
    scanned = 0
    try:
        for toc in tocs:
            if _cache_namespace_from_package(toc.name[2:-4]) != "0":
                continue
            for entry in iter_toc_entries(toc):
                scanned += 1
                if entry.logical_path.casefold() == "/packages.bin":
                    matches.append(entry)
                if scanned % 2048 == 0:
                    progress.update(scanned, detail=toc.name)
    finally:
        progress.finish()
    if not matches:
        raise RepairError(f"No root Packages.bin entry found in {cache_dir} H TOCs.")
    if len(matches) != 1:
        raise PackagesAmbiguityError(
            "Multiple live root Packages.bin entries found: "
            + "; ".join(entry.cache_path.name for entry in matches)
        )
    entry = matches[0]
    return entry, _decode_cache_entry(entry, read_cache_entry_raw(entry), oodle,
                                     progress_name="Packages.bin")

def _manifest_header_self_hash(header: bytes) -> bool:
    if len(header) < 20:
        return False
    digest = hashlib.md5(SHCC_PREAMBLE)
    digest.update(memoryview(header)[16:])
    return header[:16] == digest.digest()

def _packages_u32(data: bytes, offset: int, what: str) -> int:
    if offset < 0 or offset + 4 > len(data):
        raise RepairError(f"Truncated Packages.bin while reading {what}.")
    return struct.unpack_from("<I", data, offset)[0]

def _packages_v46_dir_block_candidate(data: bytes, offset: int) -> bool:
    """Cheap structural check for the start of a v46 shared-directory block.

    The byte after the directory string is metadata, not a reliable constant.
    One verified sample happened to contain 0x01, while the real U44.0.1 file
    reaches later blocks containing 0x00.  The reference decoder merely skips
    this byte, so use the following entity count as the structural check instead.
    """
    if offset < 0 or offset + 9 > len(data):
        return False
    dir_len = struct.unpack_from("<I", data, offset)[0]
    if not 1 <= dir_len <= 4096:
        return False
    metadata_offset = offset + 4 + dir_len
    if metadata_offset + 5 > len(data):
        return False
    raw = data[offset + 4:metadata_offset]
    if not raw.startswith(b"/"):
        return False
    # Paths seen in Packages.bin are byte strings. ASCII is overwhelmingly the
    # common case, but v46 reference decoders use latin-1 semantics, so do not
    # reject a candidate solely because one byte is >= 0x80.
    if any(byte == 0 or byte < 0x20 for byte in raw):
        return False

    # metadata byte @ metadata_offset is intentionally not interpreted.
    type_count = struct.unpack_from("<I", data, metadata_offset + 1)[0]
    return 1 <= type_count <= 5_000_000

def _parse_packages_v46_entity_table(
    data: bytes,
    table_offset: int,
    entity_count: int,
    *,
    collect_parents: bool,
) -> tuple[dict[str, str], int, int]:
    """Parse/validate the v46 directory-block table.

    Returns (parents, directory_blocks, end_offset). When collect_parents is
    False, the same full structural validation is performed without retaining
    the ~hundreds-of-thousands-entry mapping. This lets the locator prove that a
    candidate is really the entity table instead of relying on comFlags/comSize
    heuristics that are irrelevant to parent resolution.
    """
    offset = table_offset
    parents: dict[str, str] = {}
    parent_pool: dict[str, str] = {}
    seen = 0
    directory_blocks = 0
    n = len(data)
    unpack_u32 = struct.Struct("<I").unpack_from

    def require(size: int, what: str) -> None:
        if size < 0 or offset + size > n:
            raise RepairError(f"Truncated Packages.bin v46 while reading {what}.")

    def read_u32(what: str) -> int:
        nonlocal offset
        require(4, what)
        value = unpack_u32(data, offset)[0]
        offset += 4
        return value

    def read_text(what: str, *, max_len: int = 65536) -> str:
        nonlocal offset
        if offset + 4 > n:
            raise RepairError(f"Truncated Packages.bin v46 while reading {what} length.")
        size = unpack_u32(data, offset)[0]
        if size > max_len:
            raise RepairError(f"Unreasonable Packages.bin v46 {what} length: {size}.")
        start = offset + 4
        offset = start + size
        if offset > n:
            raise RepairError(f"Truncated Packages.bin v46 while reading {what}.")
        raw = data[start:offset]
        if b"\x00" in raw:
            raise RepairError(f"Embedded NUL in Packages.bin v46 {what}.")
        # Renovice's verified v46 decoder treats these fields as byte strings
        # and decodes latin-1. That is safer than rejecting the whole table when
        # a future path contains a high-bit byte.
        return raw.decode("latin1")

    progress = ActivityProgress("Parsing Packages", entity_count)
    last_report = 0
    try:
        while seen < entity_count:
            directory = read_text("directory name", max_len=4096)
            if not directory.startswith("/"):
                raise RepairError(f"Invalid Packages.bin v46 directory block: {directory!r}.")

            # One byte of per-directory metadata follows the shared directory name.
            # Do not require it to be 0x01: the U44.0.1 file contains 0x00 in later
            # blocks, and the reference decoder simply advances over this byte.
            require(1, "directory block metadata")
            offset += 1

            type_count = read_u32("directory entity count")
            remaining = entity_count - seen
            if not 1 <= type_count <= remaining:
                raise RepairError(
                    f"Unreasonable Packages.bin v46 directory entity count {type_count}; "
                    f"{remaining} entity/ies remain."
                )
            directory_blocks += 1

            for _ in range(type_count):
                filename = read_text("file name")
                offset += 3
                if offset > n:
                    raise RepairError("Truncated Packages.bin v46 while reading entity metadata.")
                base = read_text("parent type")

                if collect_parents:
                    full_path = directory + filename
                    if not base:
                        parent = ""
                    elif base.startswith("/"):
                        parent = base
                    else:
                        parent = directory + base
                    # Common parent classes often occur thousands of times.
                    # Share their strings without an unbounded secondary index.
                    if len(parent_pool) < 4096:
                        parent = parent_pool.setdefault(parent, parent)
                    else:
                        parent = parent_pool.get(parent, parent)
                    parents[full_path] = parent

            seen += type_count
            if seen - last_report >= 2048:
                progress.update(seen)
                last_report = seen
    finally:
        progress.finish()

    if seen != entity_count:
        raise RepairError(
            f"Packages.bin v46 entity count mismatch: parsed {seen}, expected {entity_count}."
        )

    return parents, directory_blocks, offset

def _packages_compression_diagnostics(
    sizes: memoryview, flags_length: int, dictionary_length: int,
    compressed_length: int, entity_count: int,
) -> list[str]:
    """Research-only checks; parent resolution does not decode property text."""
    frames_length = compressed_length - dictionary_length
    lines = [
        f"Compression buffers: flags={flags_length:,}; sizes={len(sizes) + 4:,}; "
        f"dictionary={dictionary_length:,}; frame bytes={frames_length:,}"
    ]
    total = count = value = shift = 0
    for byte in sizes:
        digit = byte & 0x7F
        if shift >= 64 or (shift == 63 and digit > 1):
            lines.append("Frame-size table diagnostic failed: ULEB128 overflow.")
            return lines
        value |= digit << shift
        if byte & 0x80:
            shift += 7
            continue
        total += value
        count += 1
        value = shift = 0
    if shift:
        lines.append("Frame-size table diagnostic failed: truncated ULEB128.")
        return lines
    minimum_flags = (entity_count + count + 7) // 8
    lines.append(
        f"Frame-size table: {count:,} frames; {total:,} bytes; "
        f"{'matches' if total == frames_length else 'does not match'} compressed frame region."
    )
    lines.append(
        f"Compression flags: {flags_length:,} bytes; minimum {minimum_flags:,} "
        f"for entity/frame flags; {'sufficient' if flags_length >= minimum_flags else 'too short'}."
    )
    return lines

def _parse_packages_seeded(
    data: bytes, *, collect_parents: bool, diagnostics: list[str] | None = None,
) -> tuple[int, int, int, dict[str, str], int]:
    """Locate and validate a v46-style table using LotusLib's calculated padding.

    Also usable for diagnostics on newer versions; this does not establish
    support for those versions in the production repair path.
    """
    if _packages_u32(data, 16, "header size") != 20:
        raise RepairError("Unsupported Packages.bin header size; expected 20.")
    version = _packages_u32(data, 20, "version")
    if version < 46 or _packages_u32(data, 24, "flags") != 1:
        raise RepairError("Expected a v46-style Packages.bin header.")

    state = _packages_u32(data, 28, "padding seed")
    offset = 32

    def skip(size: int, what: str) -> None:
        nonlocal offset
        if size < 0 or size > len(data) - offset:
            raise RepairError(f"Truncated Packages.bin while skipping {what}.")
        offset += size

    def read_u32(what: str) -> int:
        value = _packages_u32(data, offset, what)
        skip(4, what)
        return value

    def padding(mask: int) -> None:
        nonlocal state
        # LotusLib commit 3bf5ee1: Knuth MMIX LCG with unsigned 64-bit wrap.
        state = (state * 0x5851F42D4C957F2D + 0x14057B7EF767814F) & 0xFFFFFFFFFFFFFFFF
        skip((state >> 32) & mask, "seeded padding")

    padding(0xFF)
    reference_count = read_u32("reference count")
    if reference_count > 1000:
        raise RepairError(f"Unreasonable Packages.bin reference count: {reference_count}.")
    for _ in range(reference_count):
        name_length = read_u32("reference name length")
        if name_length > 2000:
            raise RepairError(f"Unreasonable Packages.bin reference name length: {name_length}.")
        skip(name_length + 2, "reference name and metadata")
    read_u32("package count")

    padding(0x3FF)
    flags_length = read_u32("compression flags length")
    skip(flags_length, "compression flags")

    padding(0x3FF)
    sizes_length = read_u32("compression sizes length")
    if sizes_length < 4:
        raise RepairError("Packages.bin compression sizes buffer lacks a dictionary length.")
    dictionary_length = _packages_u32(data, offset, "dictionary length")
    sizes_offset = offset + 4
    skip(sizes_length, "compression sizes")

    padding(0x3FF)
    compressed_length = read_u32("compressed data length")
    if not 4 <= dictionary_length <= compressed_length:
        raise RepairError("Packages.bin dictionary exceeds the compressed data buffer.")
    if data[offset:offset + 4] != b"\x37\xA4\x30\xEC":
        raise RepairError("Packages.bin Zstandard dictionary magic is missing.")
    skip(compressed_length, "compressed data")

    entity_count = read_u32("entity count")
    if not 1 <= entity_count <= 10_000_000:
        raise RepairError(f"Unreasonable Packages.bin entity count: {entity_count}.")
    if diagnostics is not None:
        diagnostics.extend(_packages_compression_diagnostics(
            memoryview(data)[sizes_offset:sizes_offset + sizes_length - 4],
            flags_length, dictionary_length, compressed_length, entity_count,
        ))
    padding(0xF)

    parents, directory_blocks, end_offset = _parse_packages_v46_entity_table(
        data, offset, entity_count, collect_parents=collect_parents
    )
    if len(data) - end_offset > 4096:
        raise RepairError("Seeded Packages.bin table left too many unexplained trailing bytes.")
    return version, entity_count, offset, parents, directory_blocks

def _locate_packages_seeded(data: bytes) -> tuple[int, int, int]:
    version, count, offset, _, _ = _parse_packages_seeded(data, collect_parents=False)
    return version, count, offset

def _locate_packages_v46(data: bytes) -> tuple[int, int, int]:
    """Return (version, entity_count, entity_table_offset) for Packages.bin v46.

    Parent-chain decoding does not need the compressed metadata text buffers
    (comFlags/comSize/comZ frames). The previous locator nevertheless required
    guessed comFlags/comSize layouts to validate the file, which made real U44
    Packages.bin files fail even when their entity table was otherwise usable.

    The useful invariant is simpler and stronger:
      * comZ starts with an embedded full Zstandard dictionary (37 A4 30 EC),
      * the u32 immediately before it is comZ length,
      * entityCount follows exactly at the end of comZ,
      * shortly after entityCount begins a directory-block table that parses
        exactly entityCount entities.

    We therefore anchor on comZ and accept a candidate only after fully parsing
    the complete entity table. No hard-coded build offsets are required.
    """
    if len(data) < 8192:
        raise RepairError("Packages.bin is too small for the v46 layout.")
    if _packages_u32(data, 16, "header size") != 20:
        raise RepairError("Unsupported Packages.bin header size; expected 20.")
    version = _packages_u32(data, 20, "version")
    if version != 46:
        raise UnsupportedPackagesVersionError(
            f"Unsupported Packages.bin version {version}; the current repairer "
            "supports only the verified v46 directory-block layout."
        )
    if _packages_u32(data, 24, "flags") != 1:
        raise RepairError("Unsupported Packages.bin flags value.")

    magic = b"\x37\xA4\x30\xEC"
    search_from = 2048
    candidates = 0
    table_errors: list[str] = []

    while True:
        dictionary_offset = data.find(magic, search_from)
        if dictionary_offset < 0:
            break
        search_from = dictionary_offset + 1
        if dictionary_offset < 4:
            continue

        com_z_len_offset = dictionary_offset - 4
        com_z_len = struct.unpack_from("<I", data, com_z_len_offset)[0]
        entity_count_offset = dictionary_offset + com_z_len
        if com_z_len < 4096 or entity_count_offset + 4 > len(data):
            continue

        entity_count = struct.unpack_from("<I", data, entity_count_offset)[0]
        if not 1 <= entity_count <= 10_000_000:
            continue
        candidates += 1

        # Renovice's verified v46 sample has a 15-byte metadata gap here. Scan a
        # wider but still tiny region so this survives nearby-build variations.
        scan_start = entity_count_offset + 4
        scan_end = min(len(data) - 9, scan_start + 8192)
        for table_offset in range(scan_start, scan_end + 1):
            if not _packages_v46_dir_block_candidate(data, table_offset):
                continue
            try:
                _parents, _directory_blocks, end_offset = _parse_packages_v46_entity_table(
                    data,
                    table_offset,
                    entity_count,
                    collect_parents=False,
                )
                trailing = len(data) - end_offset
                if trailing < 0 or trailing > 4096:
                    raise RepairError(
                        f"directory-block table left {trailing} unexplained {_plural(trailing, 'byte')} "
                        "after the entity table"
                    )
            except RepairError as exc:
                if len(table_errors) < 3:
                    table_errors.append(
                        f"table candidate 0x{table_offset:X}: {exc}"
                    )
                continue
            return version, entity_count, table_offset

    detail = ""
    if candidates == 0:
        detail = " No plausible comZ dictionary/length candidate was found."
    elif table_errors:
        detail = " " + " | ".join(table_errors)
    raise RepairError(
        "Could not structurally locate/validate the Packages.bin v46 entity table."
        + detail
    )

def _read_packages_parent_index_v46(data: bytes) -> PackagesParentIndex:
    # The deterministic path can validate and collect parents in a single pass.
    # Keep the original v46 version and size boundary, and retain the real-U44
    # structural locator if seeded parsing fails.
    try:
        if len(data) < 8192 or _packages_u32(data, 20, "version") != 46:
            raise RepairError("Not a supported v46 Packages.bin.")
        version, entity_count, _, parents, directory_blocks = _parse_packages_seeded(
            data, collect_parents=True
        )
        locator = "seeded"
    except RepairError:
        version, entity_count, table_offset = _locate_packages_v46(data)
        locator = "dictionary fallback"
        parents, directory_blocks, _end_offset = _parse_packages_v46_entity_table(
            data, table_offset, entity_count, collect_parents=True
        )

    return PackagesParentIndex(
        version=version,
        entity_count=entity_count,
        parents=parents,
        layout=f"v{version} directory-block ({locator})",
        directory_blocks=directory_blocks,
    )

def _read_packages_parent_index(header: bytes) -> PackagesParentIndex:
    """Parse the currently verified Packages.bin directory-block layout.

    The standalone repairer intentionally keeps only parser layouts that have
    been validated against a real repair workflow. Retired/experimental parser
    variants remain available through Git history instead of accumulating here.
    """
    if len(header) < 28:
        raise RepairError("Packages.bin is truncated before its fixed header.")
    version = struct.unpack_from("<I", header, 20)[0]
    if version != 46:
        raise UnsupportedPackagesVersionError(
            f"Unsupported Packages.bin version {version}; the current repairer "
            "supports only the verified v46 directory-block layout."
        )
    return _read_packages_parent_index_v46(header)

def _find_packages_objects(content_root: Path) -> list[tuple[Path, re.Match[str]]]:
    directory = content_root / "0"
    if not directory.is_dir():
        return []

    found: list[tuple[Path, re.Match[str]]] = []
    try:
        entries = list(directory.iterdir())
    except OSError as exc:
        raise RepairError(f"Could not enumerate captured Packages.bin objects in {directory}: {exc}") from exc

    for path in entries:
        match = PACKAGES_OBJECT_RE.fullmatch(path.name)
        if match is not None and path.is_file():
            found.append((path, match))

    found.sort(key=lambda item: item[0].name.casefold())
    return found

def _target_packages_hash(assets: Iterable[ManifestAsset]) -> str | None:
    hashes = {asset.manifest_hash for asset in assets
              if asset.namespace == "0" and asset.logical_path == "/Packages.bin"}
    if len(hashes) > 1:
        raise PackagesAmbiguityError("Target manifests list conflicting root Packages.bin hashes.")
    return b64m_encode(next(iter(hashes))) if hashes else None

def _load_packages_parent_index(
    content_root: Path,
    oodle: Oodle,
    *,
    expected_hash: str | None = None,
) -> tuple[Path, int, PackagesParentIndex]:
    candidates = _find_packages_objects(content_root)
    if not candidates:
        raise RepairError(
            "No captured OpenWF Content/0/Packages.bin!TYPE_HASH object was found."
        )
    if expected_hash is not None:
        candidates = [(path, match) for path, match in candidates if match.group("hash") == expected_hash]
        if not candidates:
            raise RepairError(f"No captured Packages.bin matches target manifest hash {expected_hash}.")

    errors: list[str] = []
    integrity_valid: list[tuple[Path, int, bytes]] = []
    progress = TransientLine(show_after=0.0)
    try:
        for path, match in candidates:
            width = max(20, shutil.get_terminal_size((120, 24)).columns)
            plain_prefix = "[Analyzing Packages] working | "
            available = max(4, width - len(plain_prefix) - 1)
            if len(path.name) <= available:
                shown_name = path.name
            elif available <= 3:
                shown_name = path.name[-available:]
            else:
                shown_name = "..." + path.name[-(available - 3):]
            plain = plain_prefix + shown_name
            styled = (
                "[Analyzing Packages] "
                + _color("working", ANSI_CYAN, sys.stdout)
                + " | "
                + shown_name
            )
            progress.render(styled, plain, force=True)
            try:
                with _local_object_data(path) as data:
                    progress.finish()
                    header, digest = shcc_header_and_hash(data, oodle, progress_name=path.name)
                filename_hash = match.group("hash")
                actual_hash = b64m_encode(digest)
                if actual_hash != filename_hash:
                    errors.append(
                        f"{path.name}: SHCC hash mismatch (expected {filename_hash}, got {actual_hash})"
                    )
                    del header
                    continue
                integrity_valid.append((path, int(match.group("type"), 16), header))
                del header
                if len(integrity_valid) == 2:
                    # Two integrity-valid candidates already prove ambiguity.
                    break
            except (OSError, RepairError, ValueError) as exc:
                errors.append(f"{path.name}: {exc}")
    finally:
        progress.finish()

    # Ambiguity is decided from object integrity, before interpreting the
    # Packages payload. Otherwise a stale v46 object could silently win merely
    # because the current build's v47+ object is intentionally unsupported.
    if len(integrity_valid) > 1:
        names = "; ".join(path.name for path, _type_id, _header in integrity_valid)
        raise PackagesAmbiguityError(
            "Multiple integrity-valid captured Packages.bin objects were found; "
            "remove stale objects so the target build is unambiguous: " + names
        )

    if not integrity_valid:
        detail = "; ".join(errors[:3])
        if len(errors) > 3:
            detail += f"; ... {len(errors) - 3} more"
        raise RepairError(f"Could not validate any captured Packages.bin object: {detail}")

    path, type_id, header = integrity_valid[0]
    del integrity_valid
    try:
        index = _read_packages_parent_index(header)
    except UnsupportedPackagesVersionError:
        raise
    except RepairError as exc:
        raise UnsupportedPackagesLayoutError(
            f"Integrity-valid {path.name} uses Packages.bin data that does not match "
            f"the validated v46 layout: {exc}"
        ) from exc
    return path, type_id, index

def _load_target_packages_parent_index(
    content_root: Path,
    oodle: Oodle,
    expected_hash: str | None,
    reuse_content_root: Path | None,
) -> tuple[Path, int, PackagesParentIndex]:
    try:
        return _load_packages_parent_index(content_root, oodle, expected_hash=expected_hash)
    except (PackagesAmbiguityError, UnsupportedPackagesVersionError, UnsupportedPackagesLayoutError):
        raise
    except RepairError:
        # Without a target hash, an older patch is not evidence for this build.
        if expected_hash is None or reuse_content_root is None:
            raise

    result = _load_packages_parent_index(reuse_content_root, oodle, expected_hash=expected_hash)
    print("[Packages] Reusing exact target metadata from the previous patch.")
    return result

def _packages_parent_chain(
    logical_path: str,
    parents: dict[str, str],
    *,
    max_depth: int = 128,
) -> list[str]:
    chain: list[str] = []
    parent = parents.get(logical_path)
    if not parent or parent == logical_path or max_depth <= 0:
        return chain
    seen = {logical_path}
    for _ in range(max_depth):
        chain.append(parent)
        seen.add(parent)
        parent = parents.get(parent)
        if not parent or parent in seen:
            break
    return chain

def _read_manifest_header(path: Path, expected_hash: str, oodle: Oodle) -> bytes:
    with _local_object_data(path) as data:
        header, digest = shcc_header_and_hash(data, oodle, progress_name=path.name)
    actual_hash = b64m_encode(digest)
    if actual_hash != expected_hash:
        raise RepairError(
            f"Manifest SHCC hash does not match its filename: expected {expected_hash}, got {actual_hash}"
        )
    return header

def _parse_manifest_file(manifest, oodle: Oodle):
    manifest_path, match = manifest
    suffix = match.group("suffix") or ""
    kind = match.group("kind")
    namespace = "0" + suffix if kind == "Windows" else "9" if kind == "Dx11" else "A"
    try:
        header = _read_manifest_header(manifest_path, match.group("hash"), oodle)
    except (OSError, RepairError) as exc:
        return None, None, None, exc, True

    assets = []
    section_counts = Counter()
    progress = ActivityProgress("Parsing manifest")
    try:
        version = _manifest_header_version(header)
        for section, asset_path, digest, info in parse_manifest_header(header):
            section_counts[section] += 1
            assets.append(ManifestAsset(namespace, section, asset_path, digest, info))
            count = len(assets)
            if count == 1 or count % 512 == 0:
                progress.update(count, extra=section, detail=manifest_path.name)
    except UnsupportedManifestVersionError:
        raise
    except RepairError as exc:
        return None, None, None, exc, False
    finally:
        progress.finish()
    return assets, version, section_counts, None, False

def collect_manifest_assets(
    manifests: list[tuple[Path, re.Match[str]]],
    oodle: Oodle,
    *,
    recover_invalid: bool = False,
    workers: int = 1,
) -> tuple[list[ManifestAsset], int]:
    assets: list[ManifestAsset] = []
    failures = 0

    active = min(workers, len(manifests))
    def parse_one(manifest):
        return _parse_manifest_file(manifest, oodle)

    # Report in capture order. Recovery writes are performed by the coordinator
    # only after the worker has finished reading that specific manifest.
    results = _ordered_worker_map(parse_one, manifests, active)
    try:
        for manifest in manifests:
            manifest_path, match = manifest
            print(f"[Manifest] {manifest_path.name}")
            rows, version, section_counts, error, read_failed = next(results)
            if error is not None and read_failed and recover_invalid:
                print_warning(f"Invalid captured manifest; recovering exact object: {error}",
                              prefix="[Manifest]")
                status, detail, _ = repair_object(
                    content_root=manifest_path.parent.parent,
                    name=f"0/{manifest_path.name}",
                    expected_hash=match.group("hash"),
                    oodle=oodle,
                    label="Manifest",
                    invalid_exact=(manifest_path, _single_line_console_text(error)) if isinstance(error, RepairError) else None,
                )
                if status not in {"present", "downloaded", "repaired"}:
                    print_error(f"Could not recover manifest: {detail or status}")
                    failures += 1
                    continue
                rows, version, section_counts, error, read_failed = parse_one(manifest)
                if error is not None and read_failed:
                    print_error(f"Recovered manifest remains unreadable: {error}")
                    failures += 1
                    continue
            if error is not None:
                operation = "read/parse manifest" if read_failed else "parse cache manifest"
                print_error(f"Could not {operation}: {error}")
                failures += 1
                continue
            assets.extend(rows)
            print(
                f"[Manifest] v{version} | Sections: "
                + " | ".join(
                    f"{section}: {section_counts.get(section, 0)}"
                    for section in MANIFEST_SECTION_NAMES
                )
            )
    finally:
        results.close()
    return assets, failures

def _dedupe_manifest_assets(assets: list[ManifestAsset]) -> tuple[list[ManifestAsset], int]:
    unique: list[ManifestAsset] = []
    seen: set[tuple[str, str, bytes]] = set()
    duplicates = 0
    progress = ActivityProgress("Indexing manifest", len(assets))
    try:
        for index, asset in enumerate(assets, 1):
            key = (asset.namespace, asset.logical_path, asset.manifest_hash)
            if key in seen:
                duplicates += 1
            else:
                seen.add(key)
                unique.append(asset)
            if index == 1 or index % 1024 == 0 or index == len(assets):
                progress.update(
                    index,
                    extra=f"{len(unique)} unique | {duplicates} duplicates",
                )
    finally:
        progress.finish()
    return unique, duplicates

def _existing_exact_object(
    resolver: TypeResolver,
    asset: ManifestAsset,
) -> ObservedObject | None:
    evidence = resolver.patch_evidence
    if evidence is None:
        return None
    return evidence.exact_objects.get(asset.key)

def resolve_manifest_asset_type(
    asset: ManifestAsset,
    *,
    resolver: TypeResolver,
) -> tuple[int | None, str | None]:
    type_id, source = resolver.resolve_patch(asset.namespace, asset.logical_path)
    if type_id is not None:
        return type_id, source

    type_id, source = resolver.resolve_current(asset.logical_path, asset.namespace)
    if type_id is not None:
        return type_id, source

    return None, None

def _resolve_manifest_asset_type_with_fallbacks(
    asset: ManifestAsset,
    *,
    resolver: TypeResolver,
    base_type_hint: int | None = None,
    base_group_type_hint: int | None = None,
    openwf_type_hint: int | None = None,
) -> tuple[int | None, str | None]:
    type_id, source = resolve_manifest_asset_type(asset, resolver=resolver)
    if type_id is not None:
        return type_id, source
    if base_type_hint is not None:
        return base_type_hint, "original base same-path CommonHeader type hint"
    if base_group_type_hint is not None:
        return (
            base_group_type_hint,
            "original base same-path namespace-group CommonHeader type hint",
        )
    if openwf_type_hint is not None:
        return openwf_type_hint, "exact current-session OpenWF 404 fallback"
    return None, None

def classify_manifest_against_base(
    assets: list[ManifestAsset],
    base_cache: BaseHeaderCache,
    *,
    workers: int = 1,
) -> tuple[list[ManifestAsset], int, int, dict[tuple[str, str], int | None]]:
    changed: list[ManifestAsset] = []
    unchanged = 0
    unknown = 0
    base_type_hints: dict[tuple[str, str], int | None] = {}
    ordered = sorted(assets, key=base_cache.read_order)

    def sequential_metadata():
        for key, group in groupby(ordered, key=lambda a: (a.namespace, a.logical_path)):
            metadata, had_read_error = base_cache.common_header_metadata(*key)
            yield group, metadata, had_read_error or base_cache.namespace_has_scan_errors(key[0])

    groups = (
        base_cache.parallel_metadata(ordered, min(workers, len(assets)))
        if workers > 1 and len(assets) > 1
        else sequential_metadata()
    )
    progress = ActivityProgress("Comparing base", len(assets))
    try:
        items = ((asset, metadata, incomplete) for group, metadata, incomplete in groups for asset in group)
        for index, (asset, metadata, incomplete) in enumerate(items, 1):
            # Most installed paths have exactly one base entry. Avoid
            # allocating a match list and a set for every ordinary asset.
            if len(metadata) == 1:
                digest, type_id, _ = metadata[0]
                exact = digest == asset.manifest_hash
                if not incomplete and type_id is not None:
                    _record_type_consensus(base_type_hints, (asset.namespace, asset.logical_path), type_id)
            else:
                matches = [item for item in metadata if item[0] == asset.manifest_hash] if metadata else []
                exact = bool(matches)
                if metadata and not incomplete:
                    types = {type_id for _, type_id, _ in (matches or metadata) if type_id is not None}
                    if types:
                        # Keep explicit conflicts so a different locale cannot
                        # resurrect an ambiguous namespace-group type hint.
                        hint = next(iter(types)) if len(types) == 1 else None
                        _record_type_consensus(base_type_hints, (asset.namespace, asset.logical_path), hint)

            if exact:
                unchanged += 1
            elif incomplete:
                unknown += 1
            else:
                changed.append(asset)

            if index == 1 or index % 256 == 0 or index == len(assets):
                progress.update(
                    index,
                    extra=(
                        f"Unchanged {unchanged} | Changed/new {len(changed)} | "
                        f"Unknown {unknown}"
                    ),
                )
    finally:
        groups.close()
        base_cache.close()
        progress.finish()

    return changed, unchanged, unknown, base_type_hints

def repair_manifest_asset(
    asset: ManifestAsset,
    *,
    content_root: Path,
    source_content_root: Path,
    oodle: Oodle,
    resolver: TypeResolver,
    label: str,
    base_type_hint: int | None = None,
    base_group_type_hint: int | None = None,
    openwf_type_hint: int | None = None,
    overall_progress: OverallDownloadProgress | None = None,
    rejected: dict[Path, RejectedLocalObject] | None = None,
) -> ManifestRepairResult:
    exact_object = _existing_exact_object(resolver, asset)
    invalid_exact: tuple[Path, str] | None = None
    rejected_reason = (
        _rejected_local_reason(rejected, exact_object.path)
        if exact_object is not None
        else None
    )
    if exact_object is not None and rejected_reason is None:
        try:
            with _local_object_data(exact_object.path) as existing:
                validate_shcc(
                    existing, asset.hash_b64, oodle,
                    progress_name=exact_object.path.name if overall_progress is None else None,
                )
                try:
                    existing_name = exact_object.path.relative_to(source_content_root).as_posix()
                except ValueError:
                    existing_name = exact_object.path.name
                try:
                    destination = local_path(content_root, existing_name)
                except RepairError as exc:
                    return "failed", _single_line_console_text(exc), existing_name, None
                if destination != exact_object.path:
                    try:
                        atomic_write(destination, existing, progress_label="Copying",
                                     display_name=existing_name)
                    except (OSError, RepairError) as exc:
                        return "failed", f"could not copy existing patch object: {_single_line_console_text(exc)}", existing_name, None
                    status = "copied"
                else:
                    status = "present"
                return status, f"existing patch object 0x{exact_object.type_id:X}", existing_name, None
        except OSError as exc:
            message = (f"[{label} check failed] {exact_object.path} | "
                       f"{_single_line_console_text(exc)}")
            if overall_progress is not None:
                with overall_progress.message_scope():
                    print(message)
            else:
                print(message)
        except RepairError as exc:
            invalid_exact = (exact_object.path, _single_line_console_text(exc))
        finally:
            existing = None

    type_id, source = _resolve_manifest_asset_type_with_fallbacks(
        asset,
        resolver=resolver,
        base_type_hint=base_type_hint,
        base_group_type_hint=base_group_type_hint,
        openwf_type_hint=openwf_type_hint,
    )

    if type_id is None:
        return "skipped", "type unresolved", None, None

    name = cache_name(
        asset.logical_path,
        type_id,
        asset.hash_b64,
        asset.namespace,
    )
    status, detail, http_status = repair_object(
        content_root=content_root,
        name=name,
        expected_hash=asset.hash_b64,
        oodle=oodle,
        label=label,
        expected_size=asset.cdn_size if overall_progress is not None else None,
        overall_progress=overall_progress,
        invalid_exact=invalid_exact, rejected=rejected,
    )
    if status == "failed" and openwf_type_hint is not None and openwf_type_hint != type_id:
        fallback_name = cache_name(asset.logical_path, openwf_type_hint, asset.hash_b64, asset.namespace)
        fallback_status, fallback_detail, fallback_http = repair_object(
            content_root=content_root, name=fallback_name, expected_hash=asset.hash_b64,
            oodle=oodle, label=label, expected_size=asset.cdn_size if overall_progress is not None else None,
            overall_progress=overall_progress, invalid_exact=invalid_exact, rejected=rejected,
        )
        if fallback_status == "failed":
            fallback_detail = f"{fallback_detail or 'fallback failed'}; initial {name}: {detail or status}"
        status, detail, http_status = fallback_status, fallback_detail, fallback_http
        name, source = fallback_name, "exact current-session OpenWF 404 fallback"
    if detail is None:
        return status, source, name, http_status
    if source:
        return status, f"{detail}; type from {source}", name, http_status
    return status, detail, name, http_status

def _manifest_asset_download_preflight(
    asset: ManifestAsset,
    *,
    content_root: Path,
    source_content_root: Path | None = None,
    oodle: Oodle,
    resolver: TypeResolver,
    base_type_hint: int | None = None,
    base_group_type_hint: int | None = None,
    openwf_type_hint: int | None = None,
    rejected: dict[Path, RejectedLocalObject] | None = None,
    reuse_content_root: Path | None = None,
    reuse_exact: dict[ManifestAssetKey, ObservedObject | None] | None = None,
) -> tuple[
    bool,
    ManifestRepairResult | None,
]:
    exact_object = _existing_exact_object(resolver, asset)
    invalid_exact_path: Path | None = None
    if exact_object is not None:
        try:
            with _preflight_local_object(exact_object.path, asset.hash_b64, oodle, rejected) as existing:
                if existing is not None:
                    try:
                        existing_name = exact_object.path.relative_to(content_root).as_posix()
                    except ValueError:
                        if source_content_root is None:
                            return False, None
                        try:
                            existing_name = exact_object.path.relative_to(source_content_root).as_posix()
                        except ValueError:
                            return False, None
                        try:
                            destination = local_path(content_root, existing_name)
                            atomic_write(destination, existing, progress_label="Copying",
                                         display_name=existing_name)
                        except (OSError, RepairError) as exc:
                            return False, ("failed", _single_line_console_text(exc), existing_name, None)
                        return False, ("copied", f"existing patch object 0x{exact_object.type_id:X}",
                                       existing_name, None)
                    try:
                        destination = local_path(content_root, existing_name)
                    except RepairError as exc:
                        return False, ("failed", _single_line_console_text(exc), existing_name, None)
                    if destination == exact_object.path:
                        return False, ("present", f"existing patch object 0x{exact_object.type_id:X}",
                                       existing_name, None)
                    return False, None
        except OSError:
            pass
        invalid_exact_path = exact_object.path
        existing = None

    type_id, source = _resolve_manifest_asset_type_with_fallbacks(
        asset,
        resolver=resolver,
        base_type_hint=base_type_hint,
        base_group_type_hint=base_group_type_hint,
        openwf_type_hint=openwf_type_hint,
    )
    if type_id is None:
        previous = reuse_exact.get(asset.key) if reuse_exact is not None else None
        if previous is not None and reuse_content_root is not None:
            name = cache_name(asset.logical_path, previous.type_id, asset.hash_b64, asset.namespace)
            if _reuse_exact_object(reuse_content_root, content_root, name, asset.hash_b64, oodle):
                return False, ("copied", "verified exact previous patch object", name, None)
        return False, ("skipped", "type unresolved", None, None)

    name = cache_name(asset.logical_path, type_id, asset.hash_b64, asset.namespace)
    try:
        destination = local_path(content_root, name)
    except RepairError as exc:
        detail = _single_line_console_text(exc)
        if source:
            detail = f"{detail}; type from {source}"
        return False, ("failed", detail, name, None)
    if destination != invalid_exact_path and destination.is_file():
        try:
            with _preflight_local_object(destination, asset.hash_b64, oodle, rejected) as existing:
                if existing is not None:
                    return False, ("present", source, name, None)
        except OSError:
            pass
    if reuse_content_root is not None:
        try:
            previous = local_path(reuse_content_root, name)
            with _preflight_local_object(previous, asset.hash_b64, oodle, None) as existing:
                if existing is not None:
                    atomic_write(destination, existing, progress_label="Copying", display_name=name)
                    return False, ("copied", "verified previous patch object", name, None)
        except (OSError, RepairError):
            pass
    return True, None

def plan_manifest_downloads(
    assets: list[ManifestAsset],
    *,
    content_root: Path,
    source_content_root: Path | None = None,
    oodle: Oodle,
    resolver: TypeResolver,
    base_type_hints: dict[tuple[str, str], int],
    base_group_type_hints: dict[tuple[str, str], int],
    openwf_hints: dict[ManifestAssetKey, int],
    cached_results: dict[
        ManifestAssetKey,
        ManifestRepairResult,
    ] | None = None,
    workers: int = 1,
    rejected_objects: dict[ManifestAssetKey, dict[Path, RejectedLocalObject]] | None = None,
    reuse_content_root: Path | None = None,
) -> tuple[list[ManifestAsset], int]:
    planned: list[ManifestAsset] = []
    total_bytes = 0
    reuse_exact: dict[ManifestAssetKey, ObservedObject | None] | None = None
    if reuse_content_root is not None and cached_results is not None:
        reuse_exact = {}
        wanted = {asset.key for asset in assets}
        for previous in _iter_content_objects(reuse_content_root):
            key = (previous.namespace, previous.logical_path, previous.expected_hash)
            if key not in wanted:
                continue
            if key not in reuse_exact:
                reuse_exact[key] = previous
            elif reuse_exact[key] is not None and reuse_exact[key].type_id != previous.type_id:
                reuse_exact[key] = None
        del wanted
    def preflight(asset):
        asset_key = asset.key
        rejected = {} if rejected_objects is not None else None
        result = _manifest_asset_download_preflight(
            asset,
            content_root=content_root,
            source_content_root=source_content_root if cached_results is not None else None,
            oodle=oodle,
            resolver=resolver,
            base_type_hint=base_type_hints.get((asset.namespace, asset.logical_path)),
            base_group_type_hint=base_group_type_hints.get((_namespace_group(asset.namespace), asset.logical_path)),
            openwf_type_hint=openwf_hints.get(asset_key),
            rejected=rejected,
            reuse_content_root=reuse_content_root,
            reuse_exact=reuse_exact,
        )
        return asset_key, result, rejected

    # A separate stripped export can copy verified buffers during planning.
    # Keep those writes and disk-full waits ordered; normal verification is read-only.
    active = min(workers, len(assets)) if source_content_root in (None, content_root) else 1
    results = _ordered_worker_map(preflight, assets, active)
    progress = ActivityProgress("Planning downloads", len(assets))
    try:
        for index, (asset, (asset_key, (needs_download, cached_result), rejected)) in enumerate(zip(assets, results), 1):
            if cached_result is not None and cached_results is not None:
                cached_results[asset_key] = cached_result
            if needs_download:
                if rejected and rejected_objects is not None:
                    rejected_objects[asset_key] = rejected
                planned.append(asset)
                total_bytes += asset.cdn_size
            if index == 1 or index % 256 == 0 or index == len(assets):
                progress.update(
                    index,
                    extra=f"CDN {len(planned)} | {_format_bytes(total_bytes)}",
                )
    finally:
        results.close()
        progress.finish()
    return planned, total_bytes

def _manifest_result_message(
    asset: ManifestAsset,
    result: ManifestRepairResult,
) -> str:
    status, detail, resolved_name, http_status = result
    display_name = resolved_name or (
        f"{asset.namespace}{asset.logical_path}!<unresolved-type>_{asset.hash_b64}"
    )
    if status == "downloaded":
        return (
            f"{http_status_label(http_status or 200)} {display_name} | "
            f"{_single_line_console_text(detail or 'CDN')}"
        )
    if status == "repaired":
        return (
            f"{http_status_label(http_status or 200)} [Repaired] {display_name} | "
            f"{_single_line_console_text(detail or 'CDN')}"
        )
    if status == "copied":
        return f"[Copied] {display_name} | {_single_line_console_text(detail or '')}"
    if status == "present":
        return f"[Present] {display_name}"
    if status == "skipped":
        return (
            f"[Skipped] {asset.namespace}{asset.logical_path} | hash {asset.hash_b64} | "
            f"{_single_line_console_text(detail or 'type unresolved')}"
        )
    http = (
        f" {http_status_label(http_status)}"
        if http_status is not None and http_status != 200
        else ""
    )
    reason = (
        ""
        if http_status is not None and detail == f"HTTP {http_status}"
        else f" | {_single_line_console_text(detail or 'unknown error')}"
    )
    return f"[Failed]{http} {display_name}{reason}"

def repair_planned_manifest_downloads(
    assets: list[ManifestAsset],
    *,
    content_root: Path,
    source_content_root: Path,
    oodle: Oodle,
    resolver: TypeResolver,
    label: str,
    base_type_hints: dict[tuple[str, str], int],
    base_group_type_hints: dict[tuple[str, str], int],
    openwf_hints: dict[ManifestAssetKey, int],
    overall_progress: OverallDownloadProgress,
    workers: int,
    rejected_objects: dict[ManifestAssetKey, dict[Path, RejectedLocalObject]] | None = None,
) -> dict[ManifestAssetKey, ManifestRepairResult]:
    _validate_download_workers(workers)
    workers = min(workers, len(assets))
    ordered_assets = sorted(
        assets,
        key=lambda asset: (
            f"{asset.namespace}{asset.logical_path}".casefold(),
            asset.namespace,
            asset.logical_path,
            asset.hash_b64,
        ),
    )

    cancel_event = threading.Event()

    def repair_one(asset: ManifestAsset):
        with _download_worker_context(cancel_event, overall_progress):
            _check_cancelled()
            asset_key = asset.key
            result = repair_manifest_asset(
                asset,
                content_root=content_root,
                source_content_root=source_content_root,
                oodle=oodle,
                resolver=resolver,
                label=label,
                base_type_hint=base_type_hints.get(
                    (asset.namespace, asset.logical_path)
                ),
                base_group_type_hint=base_group_type_hints.get(
                    (_namespace_group(asset.namespace), asset.logical_path)
                ),
                openwf_type_hint=openwf_hints.get(asset_key),
                overall_progress=overall_progress,
                rejected=rejected_objects.get(asset_key) if rejected_objects else None,
            )
            if result[0] in {"present", "copied"}:
                overall_progress.exclude_local(asset.cdn_size)
            return asset_key, result

    def report_finished(
        asset: ManifestAsset,
        result: ManifestRepairResult,
    ) -> None:
        with overall_progress.message_scope():
            print(_manifest_result_message(asset, result), flush=True)

    if workers <= 1 or len(assets) <= 1:
        results = {}
        for asset in ordered_assets:
            asset_key, result = repair_one(asset)
            results[asset_key] = result
            report_finished(asset, result)
        return results

    results: dict[
        ManifestAssetKey,
        ManifestRepairResult,
    ] = {}
    with ThreadPoolExecutor(
        max_workers=workers,
        thread_name_prefix="NCT-CDN",
    ) as executor:
        futures = {}
        remaining = iter(enumerate(ordered_assets))

        def submit(index: int, asset: ManifestAsset) -> None:
            try:
                future = executor.submit(repair_one, asset)
            except RuntimeError as exc:
                raise RepairError(
                    f"Could not schedule downloads with {workers} workers: {exc}. "
                    "Try a lower -j/--workers value."
                ) from exc
            futures[future] = index

        try:
            # Keep only a small bounded queue of futures, even for very large
            # patches. Results are still printed in deterministic path order.
            for _ in range(min(len(ordered_assets), workers * 2)):
                index, asset = next(remaining)
                submit(index, asset)
            completed: dict[int, ManifestRepairResult] = {}
            next_to_report = 0
            while futures:
                done, _ = wait(futures, return_when=FIRST_COMPLETED)
                for future in done:
                    index = futures.pop(future)
                    asset_key, result = future.result()
                    results[asset_key] = result
                    completed[index] = result
                while next_to_report in completed:
                    report_finished(
                        ordered_assets[next_to_report],
                        completed.pop(next_to_report),
                    )
                    next_to_report += 1
                # Keep the workers fed even if an earlier download is slow.
                # The results dictionary already retains all final results;
                # do not limit concurrency based on ordered console reporting.
                while len(futures) < workers * 2:
                    item = next(remaining, None)
                    if item is None:
                        break
                    index, asset = item
                    submit(index, asset)
        except BaseException:
            cancel_event.set()
            for future in futures:
                future.cancel()
            raise
    return results

def prepare_openwf_404s(
    requested_log: Path,
) -> tuple[Path, list[str], int, bool]:
    log_path = _io_path(requested_log.expanduser())
    if not log_path.is_file():
        raise RepairError(f"OpenWF trace log is not a file: {log_path}")
    log_path = _io_path(_io_path(log_path).resolve())
    objects, ignored, session_found = extract_openwf_missing_objects(log_path)
    return log_path, objects, ignored, session_found

def _print_installed_cache_summary(
    label: str,
    cache: BaseHeaderCache,
    requested_paths: int,
) -> None:
    matched_entries = sum(len(entries) if isinstance(entries, list) else 1
                          for entries in cache.entries.values())
    print(f"{label}: {_display_path(cache.cache_dir)}")
    print(
        f"{label} targeted matches: {matched_entries} "
        f"across {requested_paths} requested logical {_plural(requested_paths, 'path')}"
    )
    scan_error_count = sum(len(errors) for errors in cache.scan_errors.values())
    if scan_error_count:
        print_warning(
            f"{scan_error_count} {label} TOC {_plural(scan_error_count, 'file')} could not be parsed."
        )

def _select_manifest_sections(
    assets: list[ManifestAsset],
    section_mode: str,
) -> list[ManifestAsset]:
    if section_mode == "all":
        return list(assets)
    if section_mode == "no-stripped":
        return [asset for asset in assets if asset.section != "stripped"]
    if section_mode == "only-stripped":
        return [asset for asset in assets if asset.section == "stripped"]
    raise RepairError(f"Unknown manifest section mode: {section_mode}")

def _requested_manifest_keys(objects: list[str]) -> set[ManifestAssetKey]:
    return {(match.group("namespace"), match.group("logical"), match.group("hash"))
            for path in objects if (match := CDN_OBJECT_RE.fullmatch(path)) is not None}

def _matching_manifest_keys(
    assets: list[ManifestAsset], requested: set[ManifestAssetKey],
) -> set[ManifestAssetKey]:
    if not requested:
        return set()
    paths = {path for _, path, _ in requested}
    matched: set[ManifestAssetKey] = set()
    for asset in assets:
        if asset.logical_path in paths:
            key = asset.key
            if key in requested:
                matched.add(key)
    return matched

def _filter_openwf_by_section(
    objects: list[str],
    all_assets: list[ManifestAsset],
    selected_assets: list[ManifestAsset],
    section_mode: str,
) -> tuple[list[str], int]:
    if section_mode == "all" or not objects:
        return objects, 0
    requested = _requested_manifest_keys(objects)
    all_keys = _matching_manifest_keys(all_assets, requested) if section_mode == "no-stripped" else set()
    selected_keys = _matching_manifest_keys(selected_assets, requested)
    kept: list[str] = []
    omitted = 0
    for request_path in objects:
        match = CDN_OBJECT_RE.fullmatch(request_path)
        if match is None:
            continue
        key = (match.group("namespace"), match.group("logical"), match.group("hash"))
        if section_mode == "only-stripped":
            include = key in selected_keys
        else:
            include = key not in all_keys or key in selected_keys
        if include:
            kept.append(request_path)
        else:
            omitted += 1
    return kept, omitted

def _openwf_type_hints(objects: list[str]) -> dict[ManifestAssetKey, int]:
    hints: dict[ManifestAssetKey, int] = {}
    ambiguous: set[ManifestAssetKey] = set()
    for request_path in objects:
        match = CDN_OBJECT_RE.fullmatch(request_path)
        if match is None:
            continue
        key = (match.group("namespace"), match.group("logical"), match.group("hash"))
        if key in ambiguous:
            continue
        try:
            type_id = int(match.group("type"), 16)
        except ValueError:
            continue
        previous = hints.get(key)
        if previous is None:
            hints[key] = type_id
        elif previous != type_id:
            hints.pop(key, None)
            ambiguous.add(key)
    return hints

def _create_stripped_output_root(requested: Path | None = None) -> Path:
    if requested is not None:
        candidate = requested.expanduser()
        if not candidate.is_absolute():
            candidate = Path.cwd() / candidate
        candidate = _validate_windows_output_path(
            _io_path(_io_path(candidate).resolve()),
            label="Stripped-assets output path",
        )
        while True:
            try:
                candidate.mkdir(parents=True, exist_ok=False)
                try:
                    usage = shutil.disk_usage(candidate)
                    _warn_low_disk_space(candidate, int(usage.free))
                except OSError:
                    pass
                return candidate
            except FileExistsError as exc:
                raise RepairError(
                    f"Stripped-assets output path already exists: {candidate}"
                ) from exc
            except OSError as exc:
                if not _is_disk_full_error(exc):
                    raise RepairError(
                        f"Could not create stripped-assets output folder {candidate}: {exc}"
                    ) from exc
                _wait_for_disk_space(candidate.parent, 0, str(candidate))

    base = time.strftime("%Y-%m-%d_%H-%M-%S")
    cwd = _io_path(Path.cwd())
    for suffix in range(0, 1000):
        middle = "" if suffix == 0 else f"_{suffix + 1}"
        candidate = _validate_windows_output_path(
            cwd / f"{base}{middle}_stripped-assets",
            label="Stripped-assets output path",
        )
        while True:
            try:
                candidate.mkdir(parents=False, exist_ok=False)
                resolved = _io_path(candidate.resolve())
                try:
                    usage = shutil.disk_usage(resolved)
                    _warn_low_disk_space(resolved, int(usage.free))
                except OSError:
                    pass
                return resolved
            except FileExistsError:
                break
            except OSError as exc:
                if not _is_disk_full_error(exc):
                    raise RepairError(f"Could not create stripped-assets output folder {candidate}: {exc}") from exc
                _wait_for_disk_space(candidate.parent, 0, str(candidate))
    raise RepairError("Could not choose a unique stripped-assets output folder name.")

def run(
    target_root: Path,
    base_root: Path | None = None,
    *,
    patch_types_only: bool = False,
    openwf_log: Path | None = None,
    section_mode: str = "all",
    stripped_output: Path | None = None,
    download_workers: int = DEFAULT_DOWNLOAD_WORKERS,
    expected_base_fingerprint: str | None = None,
    type_cache: Path | None = DEFAULT_TYPE_CACHE,
    parallel_oodle: bool | None = None,
    reuse_content_root: Path | None = None,
    bootstrap: LauncherlessMetadata | None = None,
) -> int:
    if expected_base_fingerprint is not None:
        if patch_types_only or base_root is None:
            raise RepairError("Base fingerprint requires normal repair mode.")
        if re.fullmatch(r"[a-fA-F0-9]{64}", expected_base_fingerprint) is None:
            raise RepairError("Expected base fingerprint must be exactly 64 hexadecimal characters.")
    if section_mode not in {"all", "no-stripped", "only-stripped"}:
        raise RepairError(f"Unknown manifest section mode: {section_mode}")
    if patch_types_only and base_root is not None:
        raise RepairError("Base path cannot be combined with patch-types-only mode.")
    if patch_types_only and section_mode != "all":
        raise RepairError("Manifest section filters cannot be combined with patch-types-only mode.")
    if not patch_types_only and base_root is None:
        raise RepairError("Base path is required for repair.")
    if stripped_output is not None and section_mode != "only-stripped":
        raise RepairError("Custom stripped output requires only-stripped mode.")
    _validate_download_workers(download_workers)
    target_root = _io_path(target_root)
    if reuse_content_root is not None:
        reuse_content_root = _io_path(reuse_content_root)
    if not target_root.exists():
        raise RepairError(f"Target path does not exist: {target_root}")
    if not target_root.is_dir():
        raise RepairError(f"Target path is not a directory: {target_root}")

    target_root = _io_path(target_root.resolve())
    full_completion = base_root is not None
    base_cache_dir: Path | None = None
    if full_completion:
        assert base_root is not None
        base_root = _io_path(base_root)
        if not base_root.exists() or not base_root.is_dir():
            raise RepairError(f"Base path is not a directory: {base_root}")
        base_root = _io_path(base_root.resolve())
        base_cache_dir = find_cache_windows_dir(base_root)
        if base_cache_dir is None:
            raise RepairError(
                "The base path must point to the original, unupdated Steam base with a "
                "Cache.Windows directory."
            )
        if not _base_h_toc_files(base_cache_dir):
            raise RepairError(
                f"Base Cache.Windows contains no usable H.<package>.toc files: {base_cache_dir}"
            )
        fingerprint = base_toc_fingerprint(base_cache_dir)
        print(f"[Base] H.TOC fingerprint: {fingerprint}")
        if expected_base_fingerprint is not None:
            if fingerprint != expected_base_fingerprint.casefold():
                raise RepairError(
                    "Original Steam base fingerprint differs from the supplied value "
                    f"(expected {expected_base_fingerprint.lower()}, actual {fingerprint}). "
                    "Verify that you selected the original unupdated Steam base."
                )
            print("[Base] H.TOC fingerprint matches the pinned value.")

    if openwf_log is None:
        log_path, openwf_objects, ignored_historical, openwf_session_found = (
            None, [], 0, False
        )
    else:
        log_path, openwf_objects, ignored_historical, openwf_session_found = prepare_openwf_404s(
            openwf_log
        )

    if section_mode != "only-stripped":
        try:
            usage = shutil.disk_usage(target_root)
            _warn_low_disk_space(target_root, int(usage.free))
        except OSError:
            pass
    if bootstrap is not None:
        if _io_path(bootstrap.target_root.resolve()) != target_root:
            raise RepairError("Launcherless metadata belongs to a different target.")
        content_root = target_root / "OpenWF" / "Content"
        oodle = bootstrap.oodle
    else:
        content_root = resolve_content_root(target_root)
        oodle = Oodle(parallel=True) if download_workers > 1 and parallel_oodle is not False else Oodle()

    print(f"Warframe/update-patch root: {_display_path(target_root)}")
    print(f"OpenWF Content: {_display_path(content_root)}")
    print(f"[Info] Workers: {download_workers}")

    if bootstrap is not None:
        manifest_coverage = bootstrap.coverage
        manifest_assets_raw = bootstrap.assets
        manifest_failures = 0
        print(f"Manifests: {len(manifest_coverage.manifests)} (verified during bootstrap)")
    else:
        manifest_staging: tempfile.TemporaryDirectory[str] | None = None
        manifests = manifest_files(content_root)
        manifest_evidence_root = content_root
        if section_mode == "only-stripped":
            manifest_staging, manifest_evidence_root = _stage_manifest_evidence(content_root, staging_parent=target_root.parent)
            print("[Sections] Manifest completion is staged temporarily; source patch metadata is not modified.")

        try:
            if manifest_staging is not None:
                manifests = manifest_files(manifest_evidence_root)
            manifest_coverage = complete_target_manifests_from_h_cache(
                manifest_evidence_root,
                manifests,
                oodle,
                workers=download_workers,
            )
            manifests = manifest_coverage.manifests
            print(f"Manifests: {len(manifests)}")
            print()
            manifest_assets_raw, manifest_failures = collect_manifest_assets(
                manifests, oodle, recover_invalid=manifest_coverage.verified, workers=download_workers
            )
        finally:
            if manifest_staging is not None:
                manifest_staging.cleanup()
    all_manifest_assets, all_duplicate_entries = _dedupe_manifest_assets(manifest_assets_raw)
    if section_mode == "all":
        manifest_assets = all_manifest_assets
    else:
        selected_manifest_raw = _select_manifest_sections(manifest_assets_raw, section_mode)
        manifest_assets, _ = _dedupe_manifest_assets(selected_manifest_raw)
        del selected_manifest_raw
    del manifest_assets_raw
    if bootstrap is not None:
        bootstrap.assets.clear()

    print()
    print(
        f"Manifest assets: {len(all_manifest_assets)} unique target "
        f"{_plural(len(all_manifest_assets), 'object')} "
        f"| duplicate entries ignored: {all_duplicate_entries}"
    )
    if section_mode == "no-stripped":
        print(f"[Sections] --no-stripped: {len(manifest_assets)} selected unique {_plural(len(manifest_assets), 'object')}.")
    elif section_mode == "only-stripped":
        print(f"[Sections] --only-stripped: {len(manifest_assets)} selected unique {_plural(len(manifest_assets), 'object')}.")
        if stripped_output is None:
            print("[Sections] Stripped update assets will be exported to a separate timestamped folder.")
        else:
            print("[Sections] Stripped update assets will be exported to the requested output folder.")
    manifest_section_totals = Counter(asset.section for asset in manifest_assets)
    print(
        "Manifest assets by section (unique after dedupe): "
        + " | ".join(
            f"{section}: {manifest_section_totals.get(section, 0)}"
            for section in MANIFEST_SECTION_NAMES
        )
    )

    # Only --no-stripped needs the unfiltered inventory for log filtering.
    # Release its excluded objects before building the large base index.
    section_filtered_404s = 0
    if section_mode == "no-stripped":
        openwf_objects, section_filtered_404s = _filter_openwf_by_section(
            openwf_objects, all_manifest_assets, manifest_assets, section_mode
        )
    target_packages_hash = _target_packages_hash(all_manifest_assets)
    del all_manifest_assets

    packages_index: PackagesParentIndex | None = None
    try:
        if bootstrap is not None:
            packages_path, packages_type, packages_index = bootstrap.packages
        else:
            packages_path, packages_type, packages_index = _load_target_packages_parent_index(
                content_root, oodle, target_packages_hash, reuse_content_root
            )
        print(
            f"[Packages] Parent index: {packages_path.name} | "
            f"type 0x{packages_type:X} | {packages_index.layout} | "
            f"{packages_index.entity_count} entities | {len(packages_index.parents)} indexed paths | "
            f"{packages_index.directory_blocks} directory blocks"
            + (" | target hash matches" if target_packages_hash is not None else " | target hash not listed")
        )
    except (
        PackagesAmbiguityError,
        UnsupportedPackagesVersionError,
        UnsupportedPackagesLayoutError,
    ):
        raise
    except RepairError as exc:
        print(f"[Packages] Parent metadata unavailable: {_single_line_console_text(exc)}")

    base_type_hints: dict[tuple[str, str], int] = {}
    base_group_type_hints: dict[tuple[str, str], int] = {}
    unchanged_base = 0
    unknown_base = 0

    if full_completion:
        assert base_root is not None
        assert base_cache_dir is not None

        print()
        print("[Mode] Full update-patch completion.")
        print(f"[Base] Original unupdated Steam base: {_display_path(base_root)}")
        print(
            "[Base] Comparing target manifest hashes against the base H cache. "
            "Changed/new assets are patch candidates; manifest FontCache assets are "
            "also included proactively because the client may request them even when "
            "their base hash is unchanged."
        )

        all_manifest_keys = {(asset.namespace, asset.logical_path) for asset in manifest_assets}
        base_cache = BaseHeaderCache(
            base_cache_dir,
            all_manifest_keys,
            oodle,
            workers=download_workers,
        )
        _print_installed_cache_summary(
            "Base Cache.Windows",
            base_cache,
            len(all_manifest_keys),
        )
        del all_manifest_keys

        (
            repair_assets,
            unchanged_base,
            unknown_base,
            all_base_type_hints,
        ) = classify_manifest_against_base(manifest_assets, base_cache, workers=download_workers)
        changed_new_candidates = len(repair_assets)
        fontcache_assets = [
            asset
            for asset in manifest_assets
            if "/Temp/FontCache/" in asset.logical_path
        ]
        # Only FontCache paths can overlap this proactive addition.
        repair_keys = {asset.key for asset in repair_assets if "/Temp/FontCache/" in asset.logical_path}
        fontcache_already_selected = sum(
            1
            for asset in fontcache_assets
            if asset.key in repair_keys
        )
        proactive_fontcache = [
            asset
            for asset in fontcache_assets
            if asset.key not in repair_keys
        ]
        repair_assets.extend(proactive_fontcache)
        needed_base_keys = {(asset.namespace, asset.logical_path) for asset in repair_assets}
        needed_groups = {(_namespace_group(namespace), path) for namespace, path in needed_base_keys}
        base_group_type_hints = _group_namespace_type_hints(all_base_type_hints, needed_groups)
        base_type_hints = {key: hint for key in needed_base_keys
                           if (hint := all_base_type_hints.get(key)) is not None}
        del all_base_type_hints, needed_base_keys, needed_groups, repair_keys

        print(
            "[Base] Comparison result: "
            f"changed/new: {changed_new_candidates} | "
            f"unchanged: {unchanged_base} | "
            f"unknown: {unknown_base}"
        )
        print(
            "[FontCache] Proactive manifest coverage: "
            f"{len(fontcache_assets)} target assets | "
            f"already changed/new: {fontcache_already_selected} | "
            f"additionally included: {len(proactive_fontcache)}"
        )
        base_cache.print_type_hint_notice()
        if unknown_base:
            base_cache.print_read_error_summary()
            print_warning(
                "Some target assets could not be classified from the original base. "
                "They will not be guessed/downloaded."
            )
        del base_cache
    else:
        changed_new_candidates = 0
        proactive_fontcache = []
        print()
        print("[Mode] Patch-types-only diagnostic repair.")
        print(
            "[Mode] Base comparison is intentionally disabled in this diagnostic mode. "
            "FontCache candidates are taken directly from the target manifests and type "
            "resolution may use patch-local evidence plus the matching Warframe.x64.exe."
        )
        repair_assets = [
            asset
            for asset in manifest_assets
            if "/Temp/FontCache/" in asset.logical_path
        ]

    if section_mode == "only-stripped":
        openwf_objects, section_filtered_404s = _filter_openwf_by_section(
            openwf_objects, [], repair_assets, section_mode
        )
    openwf_hints = _openwf_type_hints(openwf_objects)
    del manifest_assets

    # Do not keep the full base/manifest index alive while building patch type evidence.
    observations = scan_existing_content_objects(content_root)
    print(f"Existing patch CDN objects: {len(observations)}")

    type_resolver = build_type_resolver(
        target_root,
        packages_index,
        observations,
        patch_types_only=patch_types_only,
        type_cache=type_cache,
        workers=download_workers,
        **({"current_tables": bootstrap.tables} if bootstrap is not None else {}),
    )
    del observations

    remaining_openwf = dict.fromkeys(openwf_objects)
    manifest_404_hint_count = 0

    stripped_output_root: Path | None = None
    repair_content_root = content_root
    if section_mode == "only-stripped":
        stripped_output_root = _create_stripped_output_root(stripped_output)
        repair_content_root = stripped_output_root / "OpenWF" / "Content"
        print(f"[Sections] Stripped output: {_display_path(stripped_output_root)}")
        print("[Sections] Source patch OpenWF/Content is not modified; output uses the same OpenWF/Content layout.")

    print()
    if full_completion:
        print(f"Manifest completion candidates: {len(repair_assets)}")
    else:
        print(f"FontCache manifest candidates: {len(repair_assets)}")

    preflight_results: dict[
        ManifestAssetKey,
        ManifestRepairResult,
    ] = {}
    rejected_objects: dict[ManifestAssetKey, dict[Path, RejectedLocalObject]] = {}
    planned_download_assets, planned_download_bytes = plan_manifest_downloads(
        repair_assets,
        content_root=repair_content_root,
        source_content_root=content_root,
        oodle=oodle,
        resolver=type_resolver,
        base_type_hints=base_type_hints,
        base_group_type_hints=base_group_type_hints,
        openwf_hints=openwf_hints,
        cached_results=preflight_results,
        workers=download_workers,
        rejected_objects=rejected_objects,
        reuse_content_root=reuse_content_root,
    )
    planned_download_files = len(planned_download_assets)
    active_download_workers = min(download_workers, planned_download_files)
    plan_suffix = (
        f" | Workers: {active_download_workers}" if planned_download_files else ""
    )
    print(
        f"[Info] Asset CDN downloads: {planned_download_files} "
        f"{_plural(planned_download_files, 'file')} | "
        f"{_format_bytes(planned_download_bytes)}{plan_suffix}"
    )
    _report_download_space(repair_content_root, planned_download_bytes)
    if openwf_objects:
        print(
            "[Info] Direct OpenWF 404 fallback objects are outside the manifest-size total; "
            "their sizes are known only if those fallback downloads are needed."
        )

    repair_label = (
        "Stripped"
        if section_mode == "only-stripped"
        else "Completion" if full_completion else "FontCache"
    )
    downloaded_results: dict[ManifestAssetKey, ManifestRepairResult] = {}
    if planned_download_files:
        overall_download_progress = OverallDownloadProgress(
            planned_download_bytes,
            planned_download_files,
        )
        try:
            downloaded_results = repair_planned_manifest_downloads(
                planned_download_assets,
                content_root=repair_content_root,
                source_content_root=content_root,
                oodle=oodle,
                resolver=type_resolver,
                label=repair_label,
                base_type_hints=base_type_hints,
                base_group_type_hints=base_group_type_hints,
                openwf_hints=openwf_hints,
                overall_progress=overall_download_progress,
                workers=download_workers,
                rejected_objects=rejected_objects,
            )
        finally:
            overall_download_progress.finish()
        print(
            f"[Saving] Completed asset CDN data: "
            f"{_format_bytes(overall_download_progress.completed)} / "
            f"{_format_bytes(overall_download_progress.total)} | "
            f"{overall_download_progress.files_completed}/"
            f"{overall_download_progress.files_total} files"
        )

    del planned_download_assets, rejected_objects

    manifest_present = 0
    manifest_copied = 0
    manifest_downloaded = 0
    manifest_repaired = 0
    manifest_failed = 0
    manifest_skipped = 0
    manifest_section_results: dict[str, Counter[str]] = {
        section: Counter() for section in MANIFEST_SECTION_NAMES
    }
    for asset in repair_assets:
        asset_key = asset.key
        result = downloaded_results.get(asset_key)
        already_reported = result is not None
        if result is None:
            result = preflight_results.get(asset_key)
        if result is None:
            result = repair_manifest_asset(
                asset,
                content_root=repair_content_root,
                source_content_root=content_root,
                oodle=oodle,
                resolver=type_resolver,
                label=repair_label,
                base_type_hint=base_type_hints.get((asset.namespace, asset.logical_path)),
                base_group_type_hint=base_group_type_hints.get(
                    (_namespace_group(asset.namespace), asset.logical_path)
                ),
                openwf_type_hint=openwf_hints.get(asset_key),
            )
        status, detail, resolved_name, _http_status = result
        if resolved_name is not None:
            # Hashes do not encode the type. Only suppress a request whose exact
            # object name was handled by the manifest stage.
            remaining_openwf.pop("/" + resolved_name, None)
        if detail and "exact current-session OpenWF 404 fallback" in detail:
            manifest_404_hint_count += 1

        if status == "present":
            manifest_present += 1
            manifest_section_results[asset.section]["present"] += 1
        elif status == "copied":
            manifest_copied += 1
            manifest_section_results[asset.section]["copied"] += 1
        elif status == "downloaded":
            manifest_downloaded += 1
            manifest_section_results[asset.section]["downloaded"] += 1
        elif status == "repaired":
            manifest_repaired += 1
            manifest_section_results[asset.section]["repaired"] += 1
        elif status == "skipped":
            manifest_skipped += 1
            manifest_section_results[asset.section]["skipped"] += 1
        else:
            manifest_failed += 1
            manifest_section_results[asset.section]["failed"] += 1

        if status != "present" and not already_reported:
            print(_manifest_result_message(asset, result), flush=True)

    openwf_objects = list(remaining_openwf)
    del downloaded_results, preflight_results, remaining_openwf

    if log_path is not None:
        print()
        print(f"[OpenWF] Trace log: {_display_path(log_path)}")
        if not openwf_session_found:
            print_warning(
                "No current-session 'Using log file:' marker was found; exact 404 recovery "
                "is skipped instead of using historical entries.",
                prefix="[OpenWF]",
            )
        print(f"[OpenWF] Current-session exact 404 type hints used for manifest candidates: {manifest_404_hint_count}")
        print(f"[OpenWF] Remaining unique hashed asset 404s for direct recovery: {len(openwf_objects)}")
        if ignored_historical:
            print(
                f"[OpenWF] Ignoring {ignored_historical} unique 404s from older "
                "server sessions in the same daily log."
            )
        if section_filtered_404s:
            print(
                f"[OpenWF] Ignoring {section_filtered_404s} current-session "
                f"{_plural(section_filtered_404s, '404')} "
                "outside the selected manifest-section mode."
            )

    openwf_present = 0
    openwf_downloaded = 0
    openwf_repaired = 0
    openwf_failed = 0

    def recover_openwf(request_path):
        match = CDN_OBJECT_RE.fullmatch(request_path)
        if match is None:
            return None
        name = request_path.lstrip("/")
        return name, repair_object(
            content_root=repair_content_root, name=name,
            expected_hash=match.group("hash"), oodle=oodle, label="OpenWF",
        )

    results = _ordered_worker_map(recover_openwf, openwf_objects, min(download_workers, len(openwf_objects)))
    try:
        for result in results:
            if result is None:
                continue
            name, (status, detail, http_status) = result
            if status == "present":
                openwf_present += 1
            elif status == "downloaded":
                openwf_downloaded += 1
                _worker_message(f"[OpenWF {_color('200', ANSI_GREEN, sys.stdout)}] {name}")
            elif status == "repaired":
                openwf_repaired += 1
                _worker_message(f"[OpenWF {_color(str(http_status or 200), ANSI_GREEN, sys.stdout)}] [Repaired] {name} | {_single_line_console_text(detail)}")
            else:
                openwf_failed += 1
                http = f" {http_status_label(http_status)}" if http_status is not None and http_status != 200 else ""
                reason = "" if http_status is not None and detail == f"HTTP {http_status}" else f" | {_single_line_console_text(detail)}"
                _worker_message(f"[OpenWF failed]{http} {name}{reason}")
    finally:
        results.close()

    print()
    if oodle.path is not None:
        print(f"Oodle: {_display_path(oodle.path)}")

    summary_label = (
        "Stripped export"
        if section_mode == "only-stripped"
        else "Full manifest completion" if full_completion
        else "FontCache repair"
    )
    copied_summary = f"Copied: {manifest_copied} | " if manifest_copied else ""
    print(
        f"{summary_label}: "
        f"Present: {manifest_present} | "
        f"{copied_summary}"
        f"Downloaded: {manifest_downloaded} | "
        f"Repaired: {manifest_repaired} | "
        f"Failed: {manifest_failed} | "
        f"Skipped: {manifest_skipped}"
    )
    section_summary_label = (
        "Manifest completion by section (unique repair candidates):"
        if full_completion
        else "FontCache repair by manifest section (unique candidates):"
    )
    print(section_summary_label)
    for section in MANIFEST_SECTION_NAMES:
        counts = manifest_section_results[section]
        candidates = sum(counts.values())
        copied_section = (
            f"Copied: {counts.get('copied', 0)} | "
            if counts.get("copied", 0)
            else ""
        )
        print(
            f"  {section}: Candidates: {candidates} | "
            f"Present: {counts.get('present', 0)} | "
            f"{copied_section}"
            f"Downloaded: {counts.get('downloaded', 0)} | "
            f"Repaired: {counts.get('repaired', 0)} | "
            f"Failed: {counts.get('failed', 0)} | "
            f"Skipped: {counts.get('skipped', 0)}"
        )

    print(f"Manifest parse failures: {manifest_failures}")
    coverage_label = {
        "verified-complete": "Verified + complete",
        "verified-recovered": f"Verified + recovered ({manifest_coverage.recovered} restored)",
        "unverified": "Unverified",
    }.get(manifest_coverage.state, manifest_coverage.state)
    print(f"Manifest coverage: {coverage_label}")
    if full_completion:
        print(
            "Base comparison: "
            f"Unchanged: {unchanged_base} | "
            f"Changed/new candidates: {changed_new_candidates} | "
            f"Proactive FontCache additions: {len(proactive_fontcache)} | "
            f"Unknown: {unknown_base}"
        )
    if log_path is not None:
        print(
            "OpenWF 404 recovery: "
            f"Present: {openwf_present} | "
            f"Downloaded: {openwf_downloaded} | "
            f"Repaired: {openwf_repaired} | "
            f"Failed: {openwf_failed}"
        )

    if patch_types_only and manifest_skipped:
        print(
            "NOTE: Some FontCache entries could not be assigned a type in "
            "--patch-types-only mode. The script tried patch-local evidence and the "
            "matching Warframe.x64.exe; no original-base type hints are available "
            "without the base positional path."
        )

    incomplete_reasons: list[str] = []
    if not manifest_coverage.verified:
        incomplete_reasons.append("target B.Cache manifest coverage is unverified")
    if manifest_failures:
        incomplete_reasons.append(f"{manifest_failures} manifest parse {_plural(manifest_failures, 'failure')}")
    if manifest_failed:
        incomplete_reasons.append(f"{manifest_failed} manifest repair {_plural(manifest_failed, 'failure')}")
    if openwf_failed:
        incomplete_reasons.append(f"{openwf_failed} OpenWF recovery {_plural(openwf_failed, 'failure')}")
    if manifest_skipped:
        incomplete_reasons.append(f"{manifest_skipped} unresolved manifest {_plural(manifest_skipped, 'type')}")
    if full_completion and unknown_base:
        incomplete_reasons.append(f"{unknown_base} unclassifiable base {_plural(unknown_base, 'asset')}")

    if incomplete_reasons:
        print_warning("Run incomplete: " + " | ".join(incomplete_reasons) + ".")
        return 1

    if section_mode == "only-stripped" and stripped_output_root is not None:
        print(f"Stripped export completed successfully: {_display_path(stripped_output_root)}")
    else:
        print("Repair completed successfully.")
    return 0

# Launcherless bootstrap. The index establishes the loose target inventory, while
# H.Cache identifies the target B.Cache manifests used for object-level comparison.
INDEX_URLS = (CDN_BASE + "index.txt", "https://origin.warframe.com/origin/00000000/index.txt")
MAX_INDEX_BYTES = 16 * 1024 * 1024
MAX_EXE_BYTES = 512 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class LauncherIndex:
    exe_name: str
    exe_md5: str
    exe_size: int
    cache_entries: int

def parse_launcher_index(data: bytes | bytearray) -> LauncherIndex:
    """Parse the observed /path.MD5.lzma,size and /path.MD5.bulk,size index."""
    try:
        text = data.decode("utf-8-sig")
    except UnicodeError as exc:
        raise RepairError("index.txt is not UTF-8.") from exc
    executable: tuple[str, str, int] | None = None
    cache_entries = 0
    for line in text.splitlines():
        if not line.strip():
            continue
        path, separator, size = line.rpartition(",")
        if not separator or not size.isascii() or not size.isdecimal() or not 1 <= int(size) <= 2**63 - 1:
            raise RepairError(f"Unsupported index.txt row: {line[:160]}")
        if path.casefold().startswith(("/lotus/", "/tools/")):
            continue
        if re.fullmatch(r"/Cache\.Windows/[^/\\]+\.[a-fA-F0-9]{32}\.(?:bulk|lzma)", path, re.I):
            cache_entries += 1
            continue
        match = re.fullmatch(r"/(Warframe\.x64\.exe\.([a-fA-F0-9]{32})\.lzma)", path, re.I)
        if match is None:
            raise RepairError(f"Unknown index.txt entry: {path[:160]}")
        row = (match.group(1), match.group(2).lower(), int(size))
        if executable is not None and executable != row:
            raise RepairError("index.txt lists conflicting target executables.")
        executable = row
    if executable is None or not cache_entries:
        raise RepairError("Incomplete index.txt: need a target executable and Cache.Windows inventory.")
    return LauncherIndex(*executable, cache_entries)


def _read_launcher_index(index_file: Path | None) -> bytes:
    if index_file is not None:
        with index_file.open("rb") as stream:
            data = stream.read(MAX_INDEX_BYTES + 1)
        if len(data) > MAX_INDEX_BYTES:
            raise RepairError("index.txt exceeds the size limit.")
        return data
    failures = []
    for url in INDEX_URLS:
        try:
            data, status = _curl_download_bytes(url, "index.txt", max_bytes=MAX_INDEX_BYTES)
            if status == 200:
                parse_launcher_index(data)
                return bytes(data)
            failures.append(f"HTTP {status}")
        except (OSError, RepairError) as exc:
            failures.append(str(exc))
    raise RepairError(f"Could not obtain a valid index.txt: {'; '.join(failures)}. Supply a current captured index with --index.")


def _bootstrap_executable(target: Path, base_root: Path, reuse_root: Path | None, index: LauncherIndex) -> Path:
    import lzma

    destination = target / "Warframe.x64.exe"
    digest = index.exe_md5
    install_root = base_root.parent if base_root.name.casefold() == "cache.windows" else base_root
    for root in (reuse_root, install_root):
        if root is not None:
            candidate = root / destination.name
            try:
                with _local_object_data(candidate) as data:
                    if hashlib.md5(data, usedforsecurity=False).hexdigest() == digest:
                        atomic_write(destination, data, progress_label="Copying", display_name=destination.name)
                        return destination
            except OSError:
                continue

    filename = index.exe_name
    if index.exe_size > MAX_EXE_BYTES:
        raise RepairError("Target executable archive exceeds the size limit.")
    body, status = _curl_download_bytes(cdn_url(filename), filename, max_bytes=index.exe_size)
    if status != 200:
        raise RepairError(f"Could not obtain target executable: HTTP {status}.")
    if len(body) != index.exe_size:
        raise RepairError("Target executable archive size differs from index.txt.")
    try:
        decoder = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE, memlimit=MAX_EXE_BYTES)
        raw = decoder.decompress(body, max_length=MAX_EXE_BYTES + 1)
    except lzma.LZMAError as exc:
        raise RepairError(f"Could not decode target executable: {exc}") from exc
    if not decoder.eof or decoder.unused_data or len(raw) > MAX_EXE_BYTES:
        raise RepairError("Target executable archive is truncated, oversized or has trailing data.")
    if hashlib.md5(raw, usedforsecurity=False).hexdigest() != digest:
        raise RepairError("Target executable MD5 differs from index.txt.")
    atomic_write(destination, raw, progress_label="Saving", display_name=destination.name)
    return destination


def _reuse_exact_object(root: Path | None, content_root: Path, name: str, expected_hash: str, oodle: Oodle) -> bool:
    if root is None:
        return False
    try:
        candidate = local_path(root, name)
        with _preflight_local_object(candidate, expected_hash, oodle, None) as data:
            if data is None:
                return False
            atomic_write(local_path(content_root, name), data, progress_label="Copying", display_name=name)
            return True
    except (OSError, RepairError):
        return False


@dataclass(slots=True)
class LauncherlessMetadata:
    target_root: Path
    oodle: Oodle
    coverage: ManifestCoverageResult
    assets: list[ManifestAsset]
    tables: ExeTypeTables
    packages: tuple[Path, int, PackagesParentIndex]


def bootstrap_launcherless(
    target: Path,
    base_root: Path,
    *,
    index_file: Path | None,
    manifest_type: int | None,
    type_cache: Path | None,
    workers: int,
    reuse_root: Path | None = None,
    reuse_content_root: Path | None = None,
    parallel_oodle: bool = True,
) -> LauncherlessMetadata:
    """Stage verified target metadata in a fresh, writable patch root."""
    _validate_download_workers(workers)
    target = _io_path(target)
    base_root = _io_path(base_root)
    reuse_root = _io_path(reuse_root) if reuse_root is not None else None
    reuse_content_root = _io_path(reuse_content_root) if reuse_content_root is not None else None
    index_file = _io_path(index_file) if index_file is not None else None
    index_data = _read_launcher_index(index_file)
    launcher_index = parse_launcher_index(index_data)
    executable = _bootstrap_executable(target, base_root, reuse_root, launcher_index)
    oodle = Oodle(parallel=parallel_oodle and workers > 1)
    if type_cache is None:
        tables = extract_type_tables_from_exe(executable, workers=workers)
    else:
        tables, hit = cached_exe_type_tables(executable, type_cache, workers=workers)
        if hit:
            print("[Types] Reused matching executable type tables from cache.")
    resolver = TypeResolver(tables, None, None)
    inferred = resolver.resolve_current("/B.Cache.Windows.bin", "0")[0]
    if manifest_type is None:
        if inferred is None:
            raise RepairError("Could not resolve the target B.Cache type from the EXE; supply --manifest-type HEX.")
        manifest_type = inferred
    elif inferred is not None and inferred != manifest_type:
        print_warning(f"Using explicitly selected manifest type {manifest_type:X} instead of inferred {inferred:X}.")

    body, index, error, status = _download_official_h_cache(manifest_type, oodle)
    if body is None or index is None:
        raise RepairError(f"Could not verify target H.Cache: {error or status}.")
    content = target / "OpenWF" / "Content"
    atomic_write(local_path(content, "0/" + _h_cache_filename(manifest_type)), body)
    # Reuse manifests solely when the exact expected embedded hash is verified.
    if reuse_content_root is not None:
        def reuse_manifest(item):
            logical_path, digest = item
            expected = b64m_encode(digest)
            name = cache_name(logical_path, manifest_type, expected, "0")
            return _reuse_exact_object(reuse_content_root, content, name, expected, oodle)
        items = list(_h_cache_b_cache_entries(index).values())
        results = _ordered_worker_map(reuse_manifest, items, min(workers, len(items)))
        try:
            for _ in results:
                pass
        finally:
            results.close()

    coverage = complete_target_manifests_from_h_cache(content, manifest_files(content), oodle, workers=workers)
    if not coverage.verified:
        raise RepairError("Could not establish complete target B.Cache coverage.")
    assets, failures = collect_manifest_assets(coverage.manifests, oodle, recover_invalid=True, workers=workers)
    if failures:
        raise RepairError("Could not parse every target B.Cache manifest.")
    packages_hash = _target_packages_hash(assets)
    packages = next((asset for asset in assets if asset.namespace == "0" and asset.logical_path == "/Packages.bin"), None)
    if packages is None or packages_hash is None:
        raise RepairError("The target manifests do not identify Packages.bin.")

    # Packages.bin is required for native parent type evidence, even when it is
    # unchanged relative to Steam. Resolve its type from the target executable
    # first; use an unambiguous base header hint if the target has no rule.
    package_type, _ = resolver.resolve_current(packages.logical_path, packages.namespace)
    if package_type is None:
        cache_dir = find_cache_windows_dir(base_root)
        if cache_dir is None:
            raise RepairError("Original Steam Cache.Windows was not found.")
        cache = BaseHeaderCache(cache_dir, {(packages.namespace, packages.logical_path)}, oodle, workers=workers)
        try:
            metadata, incomplete = cache.common_header_metadata(packages.namespace, packages.logical_path)
            types = {type_id for _, type_id, _ in metadata if type_id is not None}
            if not incomplete and not cache.namespace_has_scan_errors(packages.namespace) and len(types) == 1:
                package_type = next(iter(types))
        finally:
            cache.close()
    if package_type is None:
        raise RepairError("Could not establish a type for the target Packages.bin.")
    name = cache_name(packages.logical_path, package_type, packages_hash, packages.namespace)
    if not _reuse_exact_object(reuse_content_root, content, name, packages_hash, oodle):
        result, detail, http_status = repair_object(content_root=content, name=name,
            expected_hash=packages_hash, oodle=oodle, label="Packages", expected_size=packages.cdn_size)
        if result not in {"present", "downloaded", "repaired"}:
            raise RepairError(f"Could not obtain target Packages.bin: {detail or http_status}")
    packages_index = _load_packages_parent_index(content, oodle, expected_hash=packages_hash)

    # Detect a live update while collecting the bootstrap metadata. The
    # sentinel is mutable; all subsequent assets use immutable exact hashes.
    if _read_launcher_index(index_file) != index_data:
        raise RepairError("index.txt changed during bootstrap; refusing a mixed target.")
    _, current, error, _ = _download_official_h_cache(manifest_type, oodle)
    if current is None or current.entries != index.entries:
        raise RepairError(f"H.Cache changed or could not be verified during bootstrap: {error or 'target changed'}")
    atomic_write(local_path(content, "0/UNMANAGED"), b"")
    print("[Launcherless] Verified target EXE, H.Cache, B.Cache and Packages.bin.")
    return LauncherlessMetadata(target, oodle, coverage, assets, tables, packages_index)

def validate_frozen_patch_runtime() -> None:
    """Fail release smoke testing if the native patch dependencies were omitted."""
    _load_optional_type_dependencies()
    _require_pycurl()
    if not _native_crc32c_available() or crc32c(b"123456789") != 0xE3069283:
        raise RepairError("Native CRC32C runtime is missing or not working.")
    Oodle()._load()
