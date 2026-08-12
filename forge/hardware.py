"""Machine profiler — HashForge §4.3.

Reads the *actual* compute on this box (CPU/RAM via psutil, GPUs via the hashcat backend list) plus
the wordlists on disk, so attack ETAs later come from measured hardware rather than assumptions.
Named ``hardware`` rather than ``profile`` to avoid shadowing the stdlib ``profile`` module.
"""
from __future__ import annotations

import platform
from pathlib import Path

import psutil

from . import engine

# Extensions we treat as wordlists when scanning the wordlist dirs.
_WORDLIST_EXTS = {".txt", ".lst", ".dic", ".wordlist"}
# Count exactly up to this size; above it, estimate from a head sample so a 140MB rockyou still
# gets a usable line count without a full read stalling the profile request.
_EXACT_COUNT_CAP = 8 * 1024 * 1024
_SAMPLE_BYTES = 2 * 1024 * 1024

# (path, size, mtime) -> (lines, exact). A file's line count only changes when the file does, so
# cache it and skip re-reading unchanged wordlists on every profile load.
_line_cache: dict = {}


def cpu_info() -> dict:
    freq = psutil.cpu_freq()
    return {
        "model": platform.processor() or platform.machine(),
        "physical_cores": psutil.cpu_count(logical=False),
        "logical_cores": psutil.cpu_count(logical=True),
        "clock_mhz": round(freq.max or freq.current) if freq else None,
        "load_percent": psutil.cpu_percent(interval=0.1),
    }


def memory_info() -> dict:
    vm = psutil.virtual_memory()
    return {
        "total_mb": round(vm.total / (1024 * 1024)),
        "available_mb": round(vm.available / (1024 * 1024)),
        "used_percent": vm.percent,
    }


def gpu_info() -> dict:
    """GPU inventory, filtered to hashcat's GPU-type devices. Carries the engine's availability flag
    straight through, so 'hashcat not installed' surfaces as a real reason, not an empty list."""
    info = engine.enumerate_devices_cached()
    gpus = [d for d in info.get("devices", []) if d.get("type", "").upper() == "GPU"]
    return {"available": info["available"], "reason": info["reason"], "gpus": gpus,
            "pending": info.get("pending", False)}


def _count_lines(path: Path, size: int) -> tuple:
    """(lines, exact). Exact newline count for files up to _EXACT_COUNT_CAP; for larger files,
    estimate by sampling the head and extrapolating by average bytes-per-line -- so even a 140MB
    rockyou gets a usable count fast, instead of stalling on a full read (or returning None)."""
    try:
        if size <= _EXACT_COUNT_CAP:
            with path.open("rb") as fh:
                return sum(chunk.count(b"\n") for chunk in iter(lambda: fh.read(1024 * 1024), b"")), True
        with path.open("rb") as fh:
            sample = fh.read(_SAMPLE_BYTES)
        newlines = sample.count(b"\n")
        if newlines == 0:
            return None, False
        avg_bytes_per_line = len(sample) / newlines
        return round(size / avg_bytes_per_line), False
    except OSError:
        return None, False


def _cached_count(path: Path, size: int, mtime: float) -> tuple:
    key = (str(path), size, mtime)
    if key not in _line_cache:
        _line_cache[key] = _count_lines(path, size)
    return _line_cache[key]


def wordlists(dirs: list[Path]) -> list[dict]:
    """Scan the configured wordlist directories for candidate files. Returns name, path, size, and
    an (estimated for huge files) line count. Counts are cached per (path, size, mtime)."""
    found: list[dict] = []
    seen: set[Path] = set()
    for d in dirs:
        d = Path(d)
        if not d.is_dir():
            continue
        for child in sorted(d.iterdir()):
            if not child.is_file() or child.suffix.lower() not in _WORDLIST_EXTS:
                continue
            resolved = child.resolve()
            if resolved in seen:
                continue
            seen.add(resolved)
            try:
                st = child.stat()
            except OSError:
                continue
            count, exact = _cached_count(child, st.st_size, st.st_mtime)
            found.append({
                "name": child.name,
                "path": str(child),
                "size_bytes": st.st_size,
                "lines": count,
                "lines_exact": exact,
            })
    return found


def profile(wordlist_dirs: list[Path] | None = None) -> dict:
    """Assemble the full machine profile for the right rail."""
    return {
        "hashcat": {"available": engine.is_available(), "version": engine.version()},
        "cpu": cpu_info(),
        "memory": memory_info(),
        "gpu": gpu_info(),
        "wordlists": wordlists(wordlist_dirs or []),
        "platform": f"{platform.system()} {platform.release()}",
    }
