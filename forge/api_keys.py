"""API key management — create/delete keys for the external REST API (see api_auth.py, api_v1.py).
Session-authenticated, part of the regular app (unlike the v1 API itself). Flat like the rest of
HashForge's user model (forge/accounts.py): any signed-in user can see and revoke any key.
"""
from __future__ import annotations

from datetime import datetime, time

from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_POST

from .api_auth import display_prefix, generate_key, hash_key
from .models import ApiKey


@never_cache
def keys_view(request):
    # The raw key is only ever available for the one request right after creation -- stashed in the
    # session by create_api_key, popped (read-once) here so a page refresh can't show it again.
    new_key = request.session.pop("new_api_key", None)
    return render(request, "forge/keys.html", {
        "keys": ApiKey.objects.select_related("user").all(),
        "new_key": new_key,
        "err": request.GET.get("err", ""),
    })


def _back(err: str = ""):
    url = reverse("api_keys")
    if err:
        return redirect(f"{url}?err={err}")
    return redirect(url)


@require_POST
def create_api_key(request):
    name = request.POST.get("name", "").strip() or "unnamed key"
    expires_raw = request.POST.get("expires_at", "").strip()

    expires_at = None
    if expires_raw:
        try:
            day = datetime.strptime(expires_raw, "%Y-%m-%d").date()
        except ValueError:
            return _back(err="Invalid expiry date.")
        # End-of-day in the server's local timezone, so a same-day expiry doesn't expire on arrival.
        expires_at = timezone.make_aware(datetime.combine(day, time.max))
        if expires_at <= timezone.now():
            return _back(err="Expiry date must be in the future.")

    raw_key = generate_key()
    ApiKey.objects.create(
        user=request.user,
        name=name[:100],
        prefix=display_prefix(raw_key),
        key_hash=hash_key(raw_key),
        expires_at=expires_at,
    )
    request.session["new_api_key"] = raw_key
    return redirect("api_keys")


@require_POST
def delete_api_key(request):
    key_id = request.POST.get("key_id", "")
    key = ApiKey.objects.filter(pk=key_id).first() if key_id.isdigit() else None
    if not key:
        return _back(err="No such key.")
    key.delete()
    return redirect("api_keys")
