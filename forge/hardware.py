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
# Cap line-counting so a multi-GB rockyou-style file doesn't stall the profile request.
_LINE_COUNT_BYTE_CAP = 64 * 1024 * 1024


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
    info = engine.enumerate_devices()
    gpus = [d for d in info.get("devices", []) if d.get("type", "").upper() == "GPU"]
    return {"available": info["available"], "reason": info["reason"], "gpus": gpus}


def _approx_line_count(path: Path, size: int) -> int | None:
    """Exact newline count for files under the byte cap; None (unknown) for larger files rather
    than a slow full read of a multi-GB list."""
    if size > _LINE_COUNT_BYTE_CAP:
        return None
    try:
        with path.open("rb") as fh:
            return sum(chunk.count(b"\n") for chunk in iter(lambda: fh.read(1024 * 1024), b""))
    except OSError:
        return None


def wordlists(dirs: list[Path]) -> list[dict]:
    """Scan the configured wordlist directories for candidate files. Returns name, path, size, and
    an (approximate for huge files) line count."""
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
                size = child.stat().st_size
            except OSError:
                continue
            count = _approx_line_count(child, size)
            found.append({
                "name": child.name,
                "path": str(child),
                "size_bytes": size,
                "lines": count,
                "lines_exact": count is not None and size <= _LINE_COUNT_BYTE_CAP,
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
