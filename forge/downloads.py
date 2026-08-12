"""Background wordlist downloader with progress — HashForge §9.

Downloads a catalog entry into the wordlist directory on a daemon thread, streaming to a ``.part``
file and tracking bytes so the UI can poll a progress bar (same background-thread + poll pattern
the platform uses elsewhere, no WebSocket needed). On success the ``.part`` is atomically renamed
into place; a failure leaves no partial file behind.

Only catalog entries are downloadable (the view resolves an id -> vetted URL), so nothing here ever
fetches a client-supplied URL.
"""
from __future__ import annotations

import threading
import urllib.request
import uuid
from pathlib import Path

_CHUNK = 256 * 1024
_jobs: dict[str, dict] = {}
_lock = threading.Lock()


def _safe_name(name: str) -> str:
    """Filename only -- strip any path components a catalog filename might contain."""
    return Path(name).name


def _set(job_id: str, **fields) -> None:
    with _lock:
        job = _jobs.setdefault(job_id, {})
        job.update(fields)


def get_progress(job_id: str) -> dict | None:
    with _lock:
        job = _jobs.get(job_id)
        return dict(job) if job else None


def start(entry: dict, dest_dir: Path) -> str:
    """Kick off a download; returns a job id to poll with get_progress()."""
    job_id = uuid.uuid4().hex[:12]
    _set(job_id, id=job_id, status="starting", downloaded=0,
         total=entry.get("size") or 0, error="", filename=_safe_name(entry["filename"]))
    threading.Thread(target=_run, args=(job_id, entry, Path(dest_dir)), daemon=True).start()
    return job_id


def _run(job_id: str, entry: dict, dest_dir: Path) -> None:
    dest_dir.mkdir(parents=True, exist_ok=True)
    final = dest_dir / _safe_name(entry["filename"])
    part = final.with_suffix(final.suffix + ".part")
    try:
        req = urllib.request.Request(entry["url"], headers={"User-Agent": "HashForge/1.0"})
        with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310 -- URL is from the vetted catalog, never client input
            total = int(resp.headers.get("Content-Length") or entry.get("size") or 0)
            _set(job_id, status="downloading", total=total)
            downloaded = 0
            with part.open("wb") as fh:
                while True:
                    chunk = resp.read(_CHUNK)
                    if not chunk:
                        break
                    fh.write(chunk)
                    downloaded += len(chunk)
                    _set(job_id, downloaded=downloaded)
        part.replace(final)
        _set(job_id, status="done", downloaded=downloaded, total=downloaded, path=str(final))
    except Exception as exc:  # noqa: BLE001 -- surface any failure to the UI rather than crashing the thread
        try:
            part.unlink(missing_ok=True)
        except OSError:
            pass
        _set(job_id, status="error", error=str(exc))
