"""HTTP surface for HashForge.

Two JSON endpoints back the current slice — identify a pasted dump, and profile the machine — plus
the page itself. Live cracking and PDF reporting attach here later (build-order steps 6-8).
"""
import json
from pathlib import Path

from django.conf import settings
from django.http import JsonResponse
from django.shortcuts import render
from django.views.decorators.http import require_GET, require_POST

from . import downloads, engine, hardware, identify, install_help, planner, wordlist_catalog


def index(request):
    return render(request, "forge/index.html")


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
