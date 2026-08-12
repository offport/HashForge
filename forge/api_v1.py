"""HashForge's external REST API (/api/v1/...) — the same identify -> profile -> benchmark -> plan
-> crack -> report workflow the web UI drives, exposed for curl/scripts/CI. See api_docs.html (the
in-app reference, also served at /api-docs/) for the full contract with examples.

Every view here is decorated with @api_key_required (forge/api_auth.py): auth is a bearer API key,
not the browser session, so there's no CSRF token and no login redirect on a missing/bad key -- just
a 401 JSON body. Business logic is not duplicated here; each handler is a thin JSON<->service
adapter over the same forge/*.py modules the internal SPA endpoints (views.py) call.
"""
from __future__ import annotations

import json
from pathlib import Path

from django.conf import settings
from django.http import FileResponse, HttpResponse, JsonResponse
from django.views.decorators.http import require_GET, require_POST

from . import cracker, engine, hardware, identify, install_help, planner, report, wordlist_catalog
from . import views as _views  # reuse of small private helpers: _read_text, _resolve_wordlist, etc.
from .api_auth import api_key_required


def _json_body(request) -> dict:
    try:
        data = json.loads(request.body.decode("utf-8"))
        return data if isinstance(data, dict) else {}
    except (ValueError, AttributeError):
        return {}


@api_key_required
@require_GET
def status(request):
    return JsonResponse(install_help.hashcat_status())


@api_key_required
@require_GET
def profile(request):
    return JsonResponse(hardware.profile(settings.WORDLIST_DIRS))


@api_key_required
@require_POST
def identify_view(request):
    text = _views._read_text(request)
    if not text.strip():
        return JsonResponse({"error": "no hashes provided — send {\"text\": \"...\"}"}, status=400)
    return JsonResponse(identify.identify_dump(text))


@api_key_required
@require_POST
def benchmark(request):
    payload = _json_body(request)
    modes = payload.get("modes", [])
    modes = [int(m) for m in modes if isinstance(m, (int, str)) and str(m).lstrip("-").isdigit()]
    if not modes:
        return JsonResponse({"error": "no modes given — send {\"modes\": [0, 1000, ...]}"}, status=400)
    force = request.GET.get("force") == "1"
    return JsonResponse(engine.benchmark_cached(modes, force=force))


@api_key_required
@require_POST
def plan(request):
    payload = _json_body(request)
    mode = payload.get("mode")
    if mode is None:
        return JsonResponse({"error": "mode is required"}, status=400)
    wordlist_lines = payload.get("wordlist_lines")
    speed = engine.benchmark_cached([int(mode)])["speeds"].get(int(mode))
    return JsonResponse(planner.plan(mode, speed or 0, wordlist_lines))


@api_key_required
@require_GET
def wordlists(request):
    on_disk = _views._on_disk_names()
    entries = [{**e, "downloaded": e["filename"] in on_disk} for e in wordlist_catalog.CATALOG]
    return JsonResponse({"entries": entries})


@api_key_required
@require_POST
def crack(request):
    payload = _json_body(request)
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
        wordlist_path = _views._resolve_wordlist(payload.get("wordlist", ""))
        if wordlist_path is None:
            return JsonResponse({"error": "that strategy needs a wordlist that exists on disk"}, status=400)

    job_id = cracker.start(hashes, int(mode), strategy, wordlist_path, settings.DATA_DIR / "cracks")
    return JsonResponse({"job_id": job_id}, status=202)


@api_key_required
@require_GET
def crack_status(request, job_id: str):
    status_data = cracker.get_status(job_id)
    if status_data is None:
        return JsonResponse({"error": "unknown job"}, status=404)
    return JsonResponse(status_data)


@api_key_required
@require_POST
def report_pdf(request):
    payload = _json_body(request)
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


@api_key_required
@require_POST
def report_csv(request):
    payload = _json_body(request)
    findings = payload.get("findings") or []
    if not findings:
        return JsonResponse({"error": "no findings to export"}, status=400)
    resp = HttpResponse(report.build_csv(findings), content_type="text/csv")
    resp["Content-Disposition"] = 'attachment; filename="hashforge-findings.csv"'
    return resp
