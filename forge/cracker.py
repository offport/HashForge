"""Live crack runner — HashForge §4.5/§4.6, build-order steps 6-7.

Launches hashcat as a subprocess for a chosen strategy, streams its ``--status-json`` output for
live progress (percent, speed, recovered count), and reads cracked plaintext back from the outfile
with a strength rating. Runs on a daemon thread; the UI polls get_status() (same background-thread
+ poll pattern as the downloader — no WebSocket needed).

Recovered plaintext is sensitive: it stays in a per-job scratch dir under the data directory,
never leaves the machine, and the job-scoped potfile keeps runs independent.
"""
from __future__ import annotations

import json
import os
import subprocess
import threading
import time
import uuid
from pathlib import Path

from . import engine

# hashcat status codes we treat as "finished" (not an error): 5 = Exhausted, 6 = Cracked/Bypass.
_DONE_STATUSES = {5, 6}

# Strategy -> the strength bucket assigned to anything it cracks (§6).
_STRATEGY_STRENGTH = {"wordlist_rules": "weak", "hybrid_mask": "medium", "brute_force": "strong"}

_jobs: dict[str, dict] = {}
_lock = threading.Lock()


def _set(job_id: str, **fields) -> None:
    with _lock:
        _jobs.setdefault(job_id, {}).update(fields)


def get_status(job_id: str) -> dict | None:
    with _lock:
        job = _jobs.get(job_id)
        return dict(job) if job else None


def _strategy_args(strategy: str, hashfile: Path, wordlist: Path | None) -> list[str]:
    """hashcat attack args for a strategy. best64.rule ships inside the hashcat dir; brute force is
    bounded (mask length ≤ 6) so a launch always terminates."""
    if strategy == "wordlist_rules":
        return ["-a", "0", str(hashfile), str(wordlist), "-r", "rules/best64.rule"]
    if strategy == "hybrid_mask":
        return ["-a", "6", str(hashfile), str(wordlist), "?d?d?d"]
    if strategy == "brute_force":
        return ["-a", "3", str(hashfile), "--increment", "--increment-min", "1",
                "--increment-max", "6", "?a?a?a?a?a?a"]
    raise ValueError(f"unknown strategy {strategy!r}")


def start(hashes: list[str], mode: int, strategy: str, wordlist_path: Path | None, scratch_root: Path) -> str:
    job_id = uuid.uuid4().hex[:12]
    _set(job_id, id=job_id, status="starting", mode=mode, strategy=strategy,
         progress=0.0, speed_hs=0, recovered=0, total=len(hashes), cracked=[], error="", elapsed_seconds=0)
    threading.Thread(
        target=_run, args=(job_id, hashes, mode, strategy, wordlist_path, Path(scratch_root)), daemon=True,
    ).start()
    return job_id


def _run(job_id, hashes, mode, strategy, wordlist_path, scratch_root) -> None:
    if not engine.is_available():
        _set(job_id, status="error", error="hashcat is not installed")
        return
    job_dir = scratch_root / job_id
    job_dir.mkdir(parents=True, exist_ok=True)
    hashfile = job_dir / "hashes.txt"
    potfile = job_dir / "hashforge.pot"
    hashfile.write_text("\n".join(hashes) + "\n", encoding="utf-8")

    hc = engine.hashcat_path()
    try:
        args = _strategy_args(strategy, hashfile, wordlist_path)
    except ValueError as exc:
        _set(job_id, status="error", error=str(exc))
        return

    # Results are read from the job-scoped potfile, which is always `hash:plain` (hashcat 6.x
    # --outfile-format numbers are comma-combinable and shifted -- "3" alone is hex_plain, not
    # hash:plain -- so the potfile is the reliable source).
    cmd = [hc, "-m", str(mode), *args,
           "--potfile-path", str(potfile),
           "--status", "--status-json", "--status-timer", "1", "-w", "3", "--force"]

    _set(job_id, status="running")
    started = time.monotonic()
    try:
        # cwd = hashcat's dir so it finds its OpenCL kernels + rules (same reason as engine._run).
        proc = subprocess.Popen(
            cmd, cwd=os.path.dirname(hc), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, bufsize=1,
        )
        for line in proc.stdout:
            line = line.strip()
            if line.startswith("{"):
                _apply_status_json(job_id, line)
        proc.wait(timeout=6 * 3600)
    except Exception as exc:  # noqa: BLE001 -- report any failure to the UI
        _set(job_id, status="error", error=str(exc), elapsed_seconds=round(time.monotonic() - started, 1))
        return

    cracked = _read_cracked(potfile, hashes, strategy)
    _set(job_id, status="done", progress=100.0, cracked=cracked, recovered=len(cracked),
         elapsed_seconds=round(time.monotonic() - started, 1))


def _apply_status_json(job_id: str, line: str) -> None:
    try:
        s = json.loads(line)
    except ValueError:
        return
    fields: dict = {}
    prog = s.get("progress")
    if isinstance(prog, list) and len(prog) == 2 and prog[1]:
        fields["progress"] = round(prog[0] / prog[1] * 100, 1)
    rec = s.get("recovered_hashes")
    if isinstance(rec, list) and rec:
        fields["recovered"] = rec[0]
    devices = s.get("devices")
    if isinstance(devices, list):
        fields["speed_hs"] = sum(d.get("speed", 0) for d in devices)
    if s.get("status") in _DONE_STATUSES:
        fields["hc_status"] = s["status"]
    if fields:
        _set(job_id, **fields)


def _decode_plain(plain: str) -> str:
    """hashcat writes non-printable passwords as $HEX[....] in the potfile; decode those back."""
    if plain.startswith("$HEX[") and plain.endswith("]"):
        try:
            return bytes.fromhex(plain[5:-1]).decode("utf-8", errors="replace")
        except ValueError:
            return plain
    return plain


def _read_cracked(potfile: Path, hashes: list[str], strategy: str) -> list[dict]:
    """Map the potfile's ``hash:plain`` lines back to the input hashes with a strength rating.
    Matching by 'startswith(hash + ":")' avoids ambiguity for hashes that contain colons."""
    if not potfile.exists():
        return []
    lines = potfile.read_text(encoding="utf-8", errors="replace").splitlines()
    base_strength = _STRATEGY_STRENGTH.get(strategy, "medium")
    results = []
    for h in hashes:
        plain = None
        for ln in lines:
            if ln.startswith(h + ":"):
                plain = _decode_plain(ln[len(h) + 1:])
                break
        if plain is not None:
            strength = "weak" if plain == "" else base_strength  # empty password is always weak
            results.append({"hash": h, "plain": plain, "strength": strength})
    return results
