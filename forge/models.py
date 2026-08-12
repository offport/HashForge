"""HashForge's only persisted model: API keys for the external REST API (see api_auth.py,
api_v1.py). Everything else (crack jobs, benchmark cache, download progress) lives in memory or on
disk — this is the one thing that needs to survive a restart and be queryable.

Flat by design, matching the rest of the app (forge/accounts.py): there are no roles, so any
signed-in user can see and revoke any key, not just their own. `user` records who created a key for
attribution and default naming, not for access control.
"""
from __future__ import annotations

from django.conf import settings
from django.db import models


class ApiKey(models.Model):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="api_keys")
    name = models.CharField(max_length=100)
    # First 11 chars of the raw key (e.g. "hf_ab12cd34"), shown in the UI so a key can be
    # recognized without ever re-displaying the secret. Not itself a secret.
    prefix = models.CharField(max_length=11, unique=True)
    # sha256 hex digest of the raw key. The raw key is shown exactly once, at creation.
    key_hash = models.CharField(max_length=64, unique=True)
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField(null=True, blank=True)  # null = never expires
    last_used_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return f"{self.name} ({self.prefix}…)"

    def is_expired(self) -> bool:
        from django.utils import timezone
        return self.expires_at is not None and self.expires_at <= timezone.now()
