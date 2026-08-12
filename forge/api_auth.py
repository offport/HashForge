"""Key generation + request authentication for the external REST API (/api/v1/...).

Keys look like `hf_<48 hex chars>`. Only a sha256 hash is ever stored — the raw key is returned to
the caller exactly once, at creation time, same as GitHub/Stripe-style tokens. Requests authenticate
with `Authorization: Bearer <key>`; there's no session/cookie/CSRF involved, so v1 views are
`@csrf_exempt` and `@login_not_required` (see api_key_required below) and rely entirely on the key.
"""
from __future__ import annotations

import hashlib
import secrets
from functools import wraps

from django.contrib.auth.decorators import login_not_required
from django.http import JsonResponse
from django.utils import timezone
from django.views.decorators.csrf import csrf_exempt

from .models import ApiKey

KEY_PREFIX = "hf_"
_SECRET_HEX_CHARS = 48  # secrets.token_hex(24) -> 48 hex chars of entropy


def generate_key() -> str:
    return KEY_PREFIX + secrets.token_hex(24)


def hash_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def display_prefix(raw_key: str) -> str:
    """The part of the key shown in the UI forever after creation (e.g. "hf_ab12cd34")."""
    return raw_key[:11]


def authenticate(request) -> ApiKey | None:
    """Returns the matching, non-expired ApiKey for this request's bearer token, or None. Bumps
    last_used_at on success (best-effort — a stampede of requests may race harmlessly)."""
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    token = auth[len("Bearer "):].strip()
    if not token.startswith(KEY_PREFIX):
        return None
    key_hash = hash_key(token)
    try:
        key = ApiKey.objects.select_related("user").get(key_hash=key_hash)
    except ApiKey.DoesNotExist:
        return None
    if key.is_expired():
        return None
    ApiKey.objects.filter(pk=key.pk).update(last_used_at=timezone.now())
    return key


def api_key_required(view_func):
    """Gate a v1 API view on a valid Authorization: Bearer <key> header. Sets request.user to the
    key's owner (for attribution) and request.api_key to the ApiKey row (for handlers that want it,
    e.g. to key a per-job cache). Missing/invalid/expired key -> 401 JSON, never a login redirect."""
    @wraps(view_func)
    def wrapper(request, *args, **kwargs):
        key = authenticate(request)
        if key is None:
            return JsonResponse(
                {"error": "missing or invalid API key. Send 'Authorization: Bearer <key>'."},
                status=401,
            )
        request.user = key.user
        request.api_key = key
        return view_func(request, *args, **kwargs)
    wrapper = csrf_exempt(wrapper)
    wrapper = login_not_required(wrapper)
    return wrapper
