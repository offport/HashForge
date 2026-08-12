"""The external REST API (/api/v1/...): key auth (missing/invalid/expired/valid), login-not-required
behaviour (401 not a login redirect), CSRF exemption, and the thin JSON<->service adapters."""
import json
from datetime import timedelta
from unittest import mock

from django.test import Client, TestCase
from django.utils import timezone

from forge.api_auth import display_prefix, generate_key, hash_key
from forge.models import ApiKey


class KeyedTestCase(TestCase):
    """A v1-API test needs a real key but no browser session at all."""

    def setUp(self):
        super().setUp()
        from django.contrib.auth.models import User
        self.user = User.objects.create_user("apiuser", password="apiuser-pw-12345")
        self.raw_key = generate_key()
        self.key = ApiKey.objects.create(
            user=self.user, name="test key",
            prefix=display_prefix(self.raw_key), key_hash=hash_key(self.raw_key),
        )
        self.auth = {"HTTP_AUTHORIZATION": f"Bearer {self.raw_key}"}


class AuthGateTests(KeyedTestCase):
    def test_missing_key_is_401_not_a_login_redirect(self):
        resp = self.client.get("/api/v1/status/")
        self.assertEqual(resp.status_code, 401)
        self.assertEqual(resp.json()["error"].startswith("missing"), True)

    def test_malformed_header_is_401(self):
        resp = self.client.get("/api/v1/status/", HTTP_AUTHORIZATION="Token abc123")
        self.assertEqual(resp.status_code, 401)

    def test_unknown_key_is_401(self):
        resp = self.client.get("/api/v1/status/", HTTP_AUTHORIZATION="Bearer hf_doesnotexist")
        self.assertEqual(resp.status_code, 401)

    def test_expired_key_is_401(self):
        raw = generate_key()
        ApiKey.objects.create(user=self.user, name="expired", prefix=display_prefix(raw),
                               key_hash=hash_key(raw), expires_at=timezone.now() - timedelta(days=1))
        resp = self.client.get("/api/v1/status/", HTTP_AUTHORIZATION=f"Bearer {raw}")
        self.assertEqual(resp.status_code, 401)

    def test_valid_key_authenticates(self):
        resp = self.client.get("/api/v1/status/", **self.auth)
        self.assertEqual(resp.status_code, 200)

    def test_valid_key_bumps_last_used(self):
        self.assertIsNone(self.key.last_used_at)
        self.client.get("/api/v1/status/", **self.auth)
        self.key.refresh_from_db()
        self.assertIsNotNone(self.key.last_used_at)

    def test_no_csrf_token_required(self):
        # A curl-style client sends no cookies and no CSRF token at all; the v1 API must still work.
        strict_client = Client(enforce_csrf_checks=True)
        resp = strict_client.post("/api/v1/identify/", data=json.dumps({"text": "not-a-hash"}),
                                   content_type="application/json", **self.auth)
        self.assertNotEqual(resp.status_code, 403)


class IdentifyEndpointTests(KeyedTestCase):
    def test_identify_returns_ranked_candidates(self):
        resp = self.client.post("/api/v1/identify/",
                                 data=json.dumps({"text": "5f4dcc3b5aa765d61d8327deb882cf99"}),
                                 content_type="application/json", **self.auth)
        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertEqual(body["total"], 1)
        self.assertTrue(body["records"][0]["candidates"])

    def test_identify_rejects_empty_text(self):
        resp = self.client.post("/api/v1/identify/", data=json.dumps({"text": ""}),
                                 content_type="application/json", **self.auth)
        self.assertEqual(resp.status_code, 400)


class ProfileAndWordlistsTests(KeyedTestCase):
    def test_profile(self):
        resp = self.client.get("/api/v1/profile/", **self.auth)
        self.assertEqual(resp.status_code, 200)
        self.assertIn("cpu", resp.json())

    def test_wordlists_catalog(self):
        resp = self.client.get("/api/v1/wordlists/", **self.auth)
        self.assertEqual(resp.status_code, 200)
        self.assertIn("entries", resp.json())


class BenchmarkAndPlanTests(KeyedTestCase):
    def test_benchmark_requires_modes(self):
        resp = self.client.post("/api/v1/benchmark/", data=json.dumps({}),
                                 content_type="application/json", **self.auth)
        self.assertEqual(resp.status_code, 400)

    def test_benchmark_returns_speeds(self):
        with mock.patch("forge.engine.benchmark_cached", return_value={"speeds": {"0": 1000000}}) as m:
            resp = self.client.post("/api/v1/benchmark/", data=json.dumps({"modes": [0]}),
                                     content_type="application/json", **self.auth)
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["speeds"]["0"], 1000000)
        m.assert_called_once()

    def test_plan_requires_mode(self):
        resp = self.client.post("/api/v1/plan/", data=json.dumps({}),
                                 content_type="application/json", **self.auth)
        self.assertEqual(resp.status_code, 400)

    def test_plan_returns_strategies(self):
        with mock.patch("forge.engine.benchmark_cached", return_value={"speeds": {0: 1000000}}):
            resp = self.client.post("/api/v1/plan/",
                                     data=json.dumps({"mode": 0, "wordlist_lines": 1000}),
                                     content_type="application/json", **self.auth)
        self.assertEqual(resp.status_code, 200)
        self.assertIn("strategies", resp.json())


class CrackEndpointTests(KeyedTestCase):
    def test_crack_requires_mode_and_strategy(self):
        resp = self.client.post("/api/v1/crack/", data=json.dumps({"hashes": ["abc"]}),
                                 content_type="application/json", **self.auth)
        self.assertEqual(resp.status_code, 400)

    def test_crack_requires_hashes(self):
        resp = self.client.post("/api/v1/crack/",
                                 data=json.dumps({"mode": 0, "strategy": "brute_force", "hashes": []}),
                                 content_type="application/json", **self.auth)
        self.assertEqual(resp.status_code, 400)

    def test_crack_fails_without_hashcat(self):
        with mock.patch("forge.engine.is_available", return_value=False):
            resp = self.client.post("/api/v1/crack/", data=json.dumps({
                "mode": 0, "strategy": "brute_force", "hashes": ["5f4dcc3b5aa765d61d8327deb882cf99"],
            }), content_type="application/json", **self.auth)
        self.assertEqual(resp.status_code, 400)
        self.assertIn("hashcat", resp.json()["error"])

    def test_crack_wordlist_strategy_needs_existing_wordlist(self):
        with mock.patch("forge.engine.is_available", return_value=True):
            resp = self.client.post("/api/v1/crack/", data=json.dumps({
                "mode": 0, "strategy": "wordlist_rules", "wordlist": "does-not-exist.txt",
                "hashes": ["5f4dcc3b5aa765d61d8327deb882cf99"],
            }), content_type="application/json", **self.auth)
        self.assertEqual(resp.status_code, 400)

    def test_crack_launches_and_returns_job_id(self):
        with mock.patch("forge.engine.is_available", return_value=True), \
             mock.patch("forge.cracker.start", return_value="job-123") as m_start:
            resp = self.client.post("/api/v1/crack/", data=json.dumps({
                "mode": 0, "strategy": "brute_force", "hashes": ["5f4dcc3b5aa765d61d8327deb882cf99"],
            }), content_type="application/json", **self.auth)
        self.assertEqual(resp.status_code, 202)
        self.assertEqual(resp.json()["job_id"], "job-123")
        m_start.assert_called_once()

    def test_crack_status_unknown_job(self):
        resp = self.client.get("/api/v1/crack/no-such-job/", **self.auth)
        self.assertEqual(resp.status_code, 404)

    def test_crack_status_known_job(self):
        with mock.patch("forge.cracker.get_status", return_value={"id": "j1", "status": "running",
                                                                    "progress": 50.0}):
            resp = self.client.get("/api/v1/crack/j1/", **self.auth)
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["status"], "running")


class ReportEndpointTests(KeyedTestCase):
    FINDINGS = [{"hash": "5f4dcc3b5aa765d61d8327deb882cf99", "username": "admin", "type": "MD5",
                 "plain": "password", "strength": "weak"}]

    def test_report_requires_findings(self):
        resp = self.client.post("/api/v1/report/", data=json.dumps({}),
                                 content_type="application/json", **self.auth)
        self.assertEqual(resp.status_code, 400)

    def test_report_pdf(self):
        resp = self.client.post("/api/v1/report/",
                                 data=json.dumps({"title": "t", "findings": self.FINDINGS}),
                                 content_type="application/json", **self.auth)
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp["Content-Type"], "application/pdf")

    def test_report_csv(self):
        resp = self.client.post("/api/v1/report/csv/",
                                 data=json.dumps({"findings": self.FINDINGS}),
                                 content_type="application/json", **self.auth)
        self.assertEqual(resp.status_code, 200)
        self.assertIn("admin", resp.content.decode())
