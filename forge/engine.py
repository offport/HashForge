"""hashcat engine wrapper — HashForge §3, §4.3, build-order step 1.

Thin subprocess layer over the hashcat binary. Everything here degrades gracefully when hashcat
is not installed: discovery returns ``available: False`` with a reason, and the parse helpers are
pure functions over hashcat's text output so they're unit-testable on fixtures without the binary
present.

Parsing targets hashcat's *human-readable* output (``-I`` backend info, ``-b`` benchmark) rather
than ``--machine-readable``, because the human-readable field layout is stable and documented,
whereas the machine-readable column order has shifted between releases.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import threading

# hashcat speed units -> multiplier to raw hashes/second.
_SPEED_UNITS = {"H/s": 1, "kH/s": 1e3, "MH/s": 1e6, "GH/s": 1e9, "TH/s": 1e12, "PH/s": 1e15}

_HASHMODE_RE = re.compile(r"^Hashmode:\s*(\d+)\b(?:\s*-\s*(.+))?$")
_SPEED_RE = re.compile(r"^Speed\.#\*?\.*:\s*([\d.]+)\s*([kMGTP]?H/s)")
_SPEED_DEV_RE = re.compile(r"^Speed\.#(\d+)\.*:\s*([\d.]+)\s*([kMGTP]?H/s)")
_DEVICE_HEADER_RE = re.compile(r"^(?:Backend )?Device ID #(\d+)")
_FIELD_RE = re.compile(r"^\s*([A-Za-z().# /]+?)\.*:\s*(.+?)\s*$")
_MEM_RE = re.compile(r"(\d+)\s*MB")


def hashcat_path() -> str | None:
    return shutil.which("hashcat")


def is_available() -> bool:
    return hashcat_path() is not None


def _run(args: list[str], timeout: int = 120) -> tuple[int, str, str]:
    """Run hashcat with args, return (returncode, stdout, stderr). Raises FileNotFoundError if the
    binary isn't on PATH -- callers gate on is_available() first.

    cwd is set to hashcat's own install directory: hashcat resolves its OpenCL kernels, hcstat2,
    and module files relative to the *current working directory*, not the binary path, so running
    it from anywhere else fails with "./OpenCL/: No such file or directory"."""
    path = hashcat_path()
    if not path:
        raise FileNotFoundError("hashcat not found on PATH")
    proc = subprocess.run(
        [path, *args], capture_output=True, text=True, timeout=timeout,
        cwd=os.path.dirname(path) or None,
    )
    return proc.returncode, proc.stdout, proc.stderr


def version() -> str | None:
    if not is_available():
        return None
    try:
        _, out, _ = _run(["--version"], timeout=15)
    except (OSError, subprocess.SubprocessError):
        return None
    return out.strip() or None


# ── pure parsers (fixture-testable) ─────────────────────────────────────────────────────────────

def parse_speed(value: str, unit: str) -> float:
    """('12345.6', 'MH/s') -> 12345600000.0"""
    return float(value) * _SPEED_UNITS.get(unit, 1)


def parse_backend_info(text: str) -> list[dict]:
    """Parse ``hashcat -I`` output into a list of device dicts. Each device block starts with a
    'Device ID #N' / 'Backend Device ID #N' header, followed by 'Key....: value' fields."""
    devices: list[dict] = []
    current: dict | None = None
    for line in text.splitlines():
        header = _DEVICE_HEADER_RE.match(line.strip())
        if header:
            if current:
                devices.append(current)
            current = {"id": int(header.group(1)), "type": "", "vendor": "", "name": "",
                       "processors": None, "clock_mhz": None, "memory_total_mb": None, "memory_free_mb": None}
            continue
        if current is None:
            continue
        field = _FIELD_RE.match(line)
        if not field:
            continue
        key, val = field.group(1).strip().rstrip("."), field.group(2)
        if key == "Type":
            current["type"] = val
        elif key == "Vendor":
            current["vendor"] = val
        elif key == "Name":
            current["name"] = val
        elif key.startswith("Processor"):
            current["processors"] = _to_int(val)
        elif key == "Clock":
            current["clock_mhz"] = _to_int(val)
        elif key.startswith("Memory.Total") or key == "Memory":
            m = _MEM_RE.search(val)
            if m:
                current["memory_total_mb"] = int(m.group(1))
        elif key.startswith("Memory.Free"):
            m = _MEM_RE.search(val)
            if m:
                current["memory_free_mb"] = int(m.group(1))
    if current:
        devices.append(current)
    return devices


def parse_benchmark(text: str, default_mode: int | None = None) -> dict[int, float]:
    """Parse ``hashcat -b`` human-readable output into {hash_mode: total_hashes_per_sec}. Per-device
    'Speed.#1', 'Speed.#2' lines are summed; a 'Speed.#*' total line, if present, wins.

    ``default_mode`` handles single-mode runs (``-b -m N``), where hashcat 6.x prints the Speed
    lines with *no* 'Hashmode:' header -- the caller knows which mode it asked for, so attribute the
    speeds to it. The all-modes run (``-b``) still switches mode on each 'Hashmode:' header."""
    result: dict[int, float] = {}
    per_device: dict[int, float] = {}
    mode: int | None = default_mode
    for line in text.splitlines():
        s = line.strip()
        hm = _HASHMODE_RE.match(s)
        if hm:
            if mode is not None and mode not in result and per_device:
                result[mode] = sum(per_device.values())
            mode = int(hm.group(1))
            per_device = {}
            continue
        if mode is None:
            continue
        total = _SPEED_RE.match(s)
        if total:
            result[mode] = parse_speed(total.group(1), total.group(2))
            per_device = {}
            continue
        dev = _SPEED_DEV_RE.match(s)
        if dev:
            per_device[int(dev.group(1))] = parse_speed(dev.group(2), dev.group(3))
    if mode is not None and mode not in result and per_device:
        result[mode] = sum(per_device.values())
    return result


def _to_int(val: str) -> int | None:
    m = re.search(r"\d+", val)
    return int(m.group()) if m else None


# ── live subprocess calls (need the binary) ─────────────────────────────────────────────────────

def enumerate_devices() -> dict:
    """Compute-device inventory via ``hashcat -I``. Always returns a dict; 'available' is False with
    a reason when hashcat is missing or the call fails, so the UI can say so plainly.

    Blocking: ``hashcat -I`` initializes the GPU backend, which can take ~30s. Callers that serve a
    request should use enumerate_devices_cached() instead."""
    if not is_available():
        return {"available": False, "reason": "hashcat is not installed or not on PATH", "devices": []}
    try:
        _, out, err = _run(["-I"], timeout=60)
    except (OSError, subprocess.SubprocessError) as exc:
        return {"available": False, "reason": f"hashcat -I failed: {exc}", "devices": []}
    return {"available": True, "reason": "", "devices": parse_backend_info(out)}


# Device inventory is static for a process's lifetime, but `hashcat -I` costs ~30s (GPU backend
# init). Compute it once, in the background, so no request ever blocks on it.
_devices_cache: dict | None = None
_devices_lock = threading.Lock()
_devices_filling = False


def _device_worker() -> None:
    global _devices_cache, _devices_filling
    result = enumerate_devices()
    with _devices_lock:
        _devices_cache = result
        _devices_filling = False


def enumerate_devices_cached() -> dict:
    """Non-blocking device inventory. Returns the cached result once ready; on first call it kicks
    off the (~30s) enumeration in a background thread and reports ``pending: True`` meanwhile, so a
    profile request returns instantly and the GPU fills in shortly after."""
    global _devices_filling
    with _devices_lock:
        if _devices_cache is not None:
            return _devices_cache
        if not is_available():
            return {"available": False, "reason": "hashcat is not installed or not on PATH", "devices": [], "pending": False}
        if not _devices_filling:
            _devices_filling = True
            threading.Thread(target=_device_worker, name="hf-device-enum", daemon=True).start()
        return {"available": True, "reason": "detecting compute devices…", "devices": [], "pending": True}


def warm_devices() -> None:
    """Trigger the background device enumeration ahead of the first request (called at startup)."""
    enumerate_devices_cached()


def benchmark(modes: list[int], timeout: int = 600) -> dict:
    """Benchmark specific hash modes via ``hashcat -b -m <mode>``. Returns {'available', 'reason',
    'speeds': {mode: h_per_s}}. Real per-machine numbers -- the input to every ETA."""
    if not is_available():
        return {"available": False, "reason": "hashcat is not installed or not on PATH", "speeds": {}}
    speeds: dict[int, float] = {}
    for mode in modes:
        try:
            _, out, _ = _run(["-b", "-m", str(mode)], timeout=timeout)
        except (OSError, subprocess.SubprocessError) as exc:
            return {"available": True, "reason": f"benchmark for -m {mode} failed: {exc}", "speeds": speeds}
        speeds.update(parse_benchmark(out, default_mode=mode))
    return {"available": True, "reason": "", "speeds": speeds}


# Benchmarks are slow (seconds per mode) and stable for a given machine, so cache them for the
# process lifetime. Both the right-rail benchmark panel and the attack planner read this.
_bench_cache: dict[int, float] = {}


def benchmark_cached(modes: list[int], force: bool = False) -> dict:
    """Benchmark `modes`, reusing cached speeds. Returns {'available', 'reason',
    'speeds': {mode: h_per_s|None}}. Only un-cached modes actually invoke hashcat."""
    todo = [m for m in modes if force or m not in _bench_cache]
    reason = ""
    available = is_available()
    if todo and available:
        result = benchmark(todo)
        available = result["available"]
        reason = result["reason"]
        _bench_cache.update({m: s for m, s in result["speeds"].items()})
    return {"available": available, "reason": reason,
            "speeds": {m: _bench_cache.get(m) for m in modes}}
