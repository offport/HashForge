"""HTTP surface for HashForge.

Two JSON endpoints back the current slice — identify a pasted dump, and profile the machine — plus
the page itself. Live cracking and PDF reporting attach here later (build-order steps 6-8).
"""
import json
from pathlib import Path

from django.conf import settings
from django.http import FileResponse, HttpResponse, JsonResponse
from django.shortcuts import render
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET, require_POST

from . import (cracker, downloads, engine, hardware, identify, install_help,
               planner, report, wordlist_catalog)


@never_cache
def index(request):
    # never_cache so the browser can't serve a stale, previous-session copy of the app page after a
    # logout/login cycle -- that stale page's fetches would hit the new session and 302 to login.
    return render(request, "forge/index.html")


@never_cache
def api_docs(request):
    return render(request, "forge/api_docs.html", {"request": request})


@require_GET
def api_hashcat(request):
    """Active hashcat availability check + per-OS install commands. Backs the header status and the
    install-guidance panel (§4.3)."""
    return JsonResponse(install_help.hashcat_status())


@require_POST
def api_identify(request):
    """Body: raw dump text (either a JSON {"text": ...} or the raw request body). Returns ranked
    identification per record plus a summary."""
    text = _read_text(request)
    if not text.strip():
        return JsonResponse({"error": "no hashes provided"}, status=400)
    return JsonResponse(identify.identify_dump(text))


@require_GET
def api_profile(request):
    return JsonResponse(hardware.profile(settings.WORDLIST_DIRS))


def _download_dir() -> Path:
    """Where downloaded wordlists land: the first configured wordlist directory."""
    dirs = settings.WORDLIST_DIRS
    return Path(dirs[0]) if dirs else (settings.DATA_DIR / "wordlists")


def _on_disk_names() -> set:
    names = set()
    for d in settings.WORDLIST_DIRS:
        p = Path(d)
        if p.is_dir():
            names.update(f.name for f in p.iterdir() if f.is_file())
    return names


@require_GET
def api_wordlist_catalog(request):
    """The curated wordlist catalog, each entry flagged with whether it's already on disk (§9)."""
    on_disk = _on_disk_names()
    entries = [{**e, "downloaded": e["filename"] in on_disk} for e in wordlist_catalog.CATALOG]
    return JsonResponse({"entries": entries})


@require_POST
def api_wordlist_download(request):
    """Start downloading a catalog entry by id. Returns a job id to poll. Only catalog ids are
    accepted -- the server never fetches a client-supplied URL."""
    try:
        wid = json.loads(request.body.decode("utf-8")).get("id", "")
    except (ValueError, AttributeError):
        wid = request.POST.get("id", "")
    entry = wordlist_catalog.CATALOG_BY_ID.get(wid)
    if not entry:
        return JsonResponse({"error": "unknown wordlist id"}, status=404)
    job_id = downloads.start(entry, _download_dir())
    return JsonResponse({"job_id": job_id})


@require_GET
def api_wordlist_progress(request):
    prog = downloads.get_progress(request.GET.get("job", ""))
    if prog is None:
        return JsonResponse({"error": "unknown job"}, status=404)
    return JsonResponse(prog)


@require_POST
def api_wordlist_upload(request):
    """Bring your own wordlist — save an uploaded file into the wordlist directory (§9)."""
    f = request.FILES.get("file")
    if not f:
        return JsonResponse({"error": "no file uploaded"}, status=400)
    name = Path(f.name).name  # strip any path components
    if not name:
        return JsonResponse({"error": "invalid filename"}, status=400)
    dest_dir = _download_dir()
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / name
    with dest.open("wb") as fh:
        for chunk in f.chunks():
            fh.write(chunk)
    return JsonResponse({"ok": True, "name": name, "size": dest.stat().st_size})


@require_POST
def api_benchmark(request):
    """Benchmark hash modes on this machine (cached). Body: {"modes": [0, 1000, ...]}. Slow on the
    first call per mode; feeds the right-rail benchmark panel and the attack planner's ETAs."""
    try:
        modes = json.loads(request.body.decode("utf-8")).get("modes", [])
    except (ValueError, AttributeError):
        modes = []
    modes = [int(m) for m in modes if isinstance(m, (int, str)) and str(m).lstrip("-").isdigit()]
    if not modes:
        return JsonResponse({"error": "no modes given"}, status=400)
    force = request.GET.get("force") == "1"
    return JsonResponse(engine.benchmark_cached(modes, force=force))


def _resolve_wordlist(name: str) -> Path | None:
    """Resolve a wordlist filename to a real path inside a configured wordlist dir (path-stripped,
    so a crafted name can't escape)."""
    safe = Path(name or "").name
    if not safe:
        return None
    for d in settings.WORDLIST_DIRS:
        candidate = Path(d) / safe
        if candidate.is_file():
            return candidate
    return None


@require_POST
def api_crack(request):
    """Launch a crack: {"mode": int, "strategy": id, "wordlist": name?, "hashes": [...]}. Returns a
    job id to poll. Wordlist strategies require a wordlist that exists on disk."""
    try:
        payload = json.loads(request.body.decode("utf-8"))
    except (ValueError, AttributeError):
        return JsonResponse({"error": "invalid request body"}, status=400)

    mode = payload.get("mode")
    strategy = payload.get("strategy")
    hashes = [str(h).strip() for h in payload.get("hashes", []) if str(h).strip()]
    if mode is None or strategy not in ("wordlist_rules", "hybrid_mask", "brute_force"):
        return JsonResponse({"error": "mode and a valid strategy are required"}, status=400)
    if not hashes:
        return JsonResponse({"error": "no hashes to crack"}, status=400)
    if not engine.is_available():
        return JsonResponse({"error": "hashcat is not installed"}, status=400)

    wordlist_path = None
    if strategy in ("wordlist_rules", "hybrid_mask"):
        wordlist_path = _resolve_wordlist(payload.get("wordlist", ""))
        if wordlist_path is None:
            return JsonResponse({"error": "that strategy needs a wordlist that exists on disk"}, status=400)

    job_id = cracker.start(hashes, int(mode), strategy, wordlist_path, settings.DATA_DIR / "cracks")
    return JsonResponse({"job_id": job_id})


@require_GET
def api_crack_status(request):
    status = cracker.get_status(request.GET.get("job", ""))
    if status is None:
        return JsonResponse({"error": "unknown job"}, status=404)
    return JsonResponse(status)


@require_POST
def api_report(request):
    """Render a client-ready PDF: {"title", "strategy", "findings": [{hash,type,username,plain,
    strength}]}. Streamed back, never written to disk (§4.6)."""
    try:
        payload = json.loads(request.body.decode("utf-8"))
    except (ValueError, AttributeError):
        return JsonResponse({"error": "invalid request body"}, status=400)
    findings = payload.get("findings") or []
    if not findings:
        return JsonResponse({"error": "no findings to report"}, status=400)
    try:
        buf = report.build_report(payload.get("title", "Password Assessment"),
                                  payload.get("strategy", ""), findings,
                                  elapsed_seconds=payload.get("elapsed_seconds"))
    except RuntimeError as exc:
        return JsonResponse({"error": str(exc)}, status=500)
    return FileResponse(buf, as_attachment=True, filename="hashforge-report.pdf",
                        content_type="application/pdf")


@require_POST
def api_report_csv(request):
    """The findings as a downloadable CSV: {"findings": [...]}. Same data as the PDF (§4.6)."""
    try:
        payload = json.loads(request.body.decode("utf-8"))
    except (ValueError, AttributeError):
        return JsonResponse({"error": "invalid request body"}, status=400)
    findings = payload.get("findings") or []
    if not findings:
        return JsonResponse({"error": "no findings to export"}, status=400)
    resp = HttpResponse(report.build_csv(findings), content_type="text/csv")
    resp["Content-Disposition"] = 'attachment; filename="hashforge-findings.csv"'
    return resp


@require_POST
def api_plan(request):
    """Build the attack plan for a confirmed mode. Body: {"mode": int, "wordlist_lines": int?}.
    Benchmarks the mode (cached) for a hardware-tuned ETA on each strategy (§4.4)."""
    try:
        payload = json.loads(request.body.decode("utf-8"))
    except (ValueError, AttributeError):
        payload = {}
    mode = payload.get("mode")
    wordlist_lines = payload.get("wordlist_lines")
    speed = None
    if mode is not None:
        speed = engine.benchmark_cached([int(mode)])["speeds"].get(int(mode))
    return JsonResponse(planner.plan(mode, speed or 0, wordlist_lines))


def _read_text(request) -> str:
    ctype = request.content_type or ""
    if ctype.startswith("application/json"):
        try:
            return json.loads(request.body.decode("utf-8")).get("text", "")
        except (ValueError, AttributeError):
            return ""
    if "text" in request.POST:
        return request.POST["text"]
    return request.body.decode("utf-8", errors="replace")
