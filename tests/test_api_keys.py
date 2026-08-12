"""API key management UI: create (with/without expiry), delete, flat visibility across users."""
import re
from datetime import timedelta

from django.contrib.auth.models import User
from django.test import TestCase
from django.utils import timezone

from forge.models import ApiKey

from .authbase import AuthedTestCase


class KeysPageAccessTests(TestCase):
    def test_keys_page_requires_login(self):
        resp = self.client.get("/keys/")
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/login/", resp["Location"])


class CreateApiKeyTests(AuthedTestCase):
    def test_create_key_with_no_expiry(self):
        resp = self.client.post("/keys/create/", {"name": "ci pipeline"}, follow=True)
        key = ApiKey.objects.get(name="ci pipeline")
        self.assertIsNone(key.expires_at)
        self.assertEqual(key.user, self.user)
        self.assertTrue(key.prefix.startswith("hf_"))
        # the raw key is shown exactly once, right after creation
        self.assertContains(resp, "key created")

    def test_created_key_authenticates_the_v1_api(self):
        resp = self.client.post("/keys/create/", {"name": "smoke"}, follow=True)
        match = re.search(r'id="newKeyText">(hf_[0-9a-f]+)<', resp.content.decode())
        self.assertIsNotNone(match, "raw key not found in the one-time reveal banner")
        raw_key = match.group(1)
        self.client.logout()
        r = self.client.get("/api/v1/status/", HTTP_AUTHORIZATION=f"Bearer {raw_key}")
        self.assertEqual(r.status_code, 200)

    def test_new_key_not_shown_twice(self):
        first = self.client.post("/keys/create/", {"name": "one-shot"}, follow=True)
        self.assertContains(first, "key created")
        second = self.client.get("/keys/")
        self.assertNotContains(second, "key created")

    def test_create_key_with_future_expiry(self):
        future = (timezone.now() + timedelta(days=30)).strftime("%Y-%m-%d")
        self.client.post("/keys/create/", {"name": "temp", "expires_at": future})
        key = ApiKey.objects.get(name="temp")
        self.assertIsNotNone(key.expires_at)
        self.assertFalse(key.is_expired())

    def test_create_key_rejects_past_expiry(self):
        past = (timezone.now() - timedelta(days=1)).strftime("%Y-%m-%d")
        resp = self.client.post("/keys/create/", {"name": "bad", "expires_at": past}, follow=True)
        self.assertFalse(ApiKey.objects.filter(name="bad").exists())
        self.assertContains(resp, "must be in the future")

    def test_create_key_rejects_malformed_date(self):
        resp = self.client.post("/keys/create/", {"name": "bad", "expires_at": "not-a-date"}, follow=True)
        self.assertFalse(ApiKey.objects.filter(name="bad").exists())
        self.assertContains(resp, "Invalid expiry date")

    def test_unnamed_key_gets_default_name(self):
        self.client.post("/keys/create/", {})
        self.assertTrue(ApiKey.objects.filter(name="unnamed key").exists())


class DeleteApiKeyTests(AuthedTestCase):
    def test_delete_key(self):
        key = ApiKey.objects.create(user=self.user, name="doomed", prefix="hf_aaaaaaaaa",
                                     key_hash="a" * 64)
        self.client.post("/keys/delete/", {"key_id": key.id})
        self.assertFalse(ApiKey.objects.filter(pk=key.id).exists())

    def test_delete_unknown_key_is_a_no_op_with_error(self):
        resp = self.client.post("/keys/delete/", {"key_id": 99999}, follow=True)
        self.assertContains(resp, "No such key")

    def test_any_user_can_delete_any_key(self):
        # flat model, same as user management: not just the key's own creator can revoke it.
        other = User.objects.create_user("other", password="other-pw-12345")
        key = ApiKey.objects.create(user=other, name="not mine", prefix="hf_bbbbbbbbb",
                                     key_hash="b" * 64)
        self.client.post("/keys/delete/", {"key_id": key.id})
        self.assertFalse(ApiKey.objects.filter(pk=key.id).exists())

    def test_deleted_key_stops_authenticating(self):
        from forge.api_auth import generate_key, hash_key, display_prefix
        raw = generate_key()
        key = ApiKey.objects.create(user=self.user, name="revoke-me", prefix=display_prefix(raw),
                                     key_hash=hash_key(raw))
        self.client.post("/keys/delete/", {"key_id": key.id})
        r = self.client.get("/api/v1/status/", HTTP_AUTHORIZATION=f"Bearer {raw}")
        self.assertEqual(r.status_code, 401)


class KeysPageListingTests(AuthedTestCase):
    def test_keys_from_all_users_are_listed(self):
        other = User.objects.create_user("someoneelse", password="someoneelse-pw-1")
        ApiKey.objects.create(user=other, name="theirs", prefix="hf_ccccccccc", key_hash="c" * 64)
        resp = self.client.get("/keys/")
        self.assertContains(resp, "theirs")
        self.assertContains(resp, "someoneelse")
