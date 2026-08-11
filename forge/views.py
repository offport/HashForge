"""HTTP surface for HashForge.

Two JSON endpoints back the current slice — identify a pasted dump, and profile the machine — plus
the page itself. Live cracking and PDF reporting attach here later (build-order steps 6-8).
"""
import json

from django.conf import settings
from django.http import JsonResponse
from django.shortcuts import render
from django.views.decorators.http import require_GET, require_POST

from . import hardware, identify


def index(request):
    return render(request, "forge/index.html")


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
