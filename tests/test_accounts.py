"""Auth + user management: bootstrap first login, login gating, and user CRUD (all users equal)."""
from django.contrib.auth.models import User
from django.test import TestCase, override_settings

from .authbase import AuthedTestCase


@override_settings(BOOTSTRAP_USERNAME="admin", BOOTSTRAP_PASSWORD="hashforge")
class BootstrapTests(TestCase):
    def test_login_page_shows_hint_when_no_users(self):
        resp = self.client.get("/login/")
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, "First-run login")
        self.assertContains(resp, "admin")
        self.assertContains(resp, "hashforge")

    def test_bootstrap_creates_first_user_and_logs_in(self):
        self.assertFalse(User.objects.exists())
        resp = self.client.post("/login/", {"username": "admin", "password": "hashforge"})
        self.assertRedirects(resp, "/", fetch_redirect_response=False)
        self.assertTrue(User.objects.filter(username="admin").exists())

    def test_hint_gone_after_first_user(self):
        User.objects.create_user("someone", password="a-real-password")
        resp = self.client.get("/login/")
        self.assertNotContains(resp, "First-run login")

    def test_bootstrap_rejected_once_users_exist(self):
        User.objects.create_user("someone", password="a-real-password")
        resp = self.client.post("/login/", {"username": "admin", "password": "hashforge"})
        self.assertContains(resp, "Invalid username or password")
        self.assertFalse(User.objects.filter(username="admin").exists())


class LoginGateTests(TestCase):
    def test_app_redirects_to_login_when_anonymous(self):
        resp = self.client.get("/")
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/login/", resp["Location"])

    def test_api_requires_login(self):
        resp = self.client.get("/api/profile/")
        self.assertEqual(resp.status_code, 302)

    def test_login_page_is_public(self):
        self.assertEqual(self.client.get("/login/").status_code, 200)


class AuthedAccessTests(AuthedTestCase):
    def test_app_loads_when_authenticated(self):
        self.assertEqual(self.client.get("/").status_code, 200)

    def test_users_page_loads(self):
        resp = self.client.get("/users/")
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, "tester")


class UserManagementTests(AuthedTestCase):
    def test_create_user(self):
        self.client.post("/users/create/", {"username": "bob", "password": "bobs-password-1"})
        self.assertTrue(User.objects.filter(username="bob").exists())

    def test_create_rejects_duplicate(self):
        resp = self.client.post("/users/create/", {"username": "tester", "password": "another-pw-12"}, follow=True)
        self.assertContains(resp, "already exists")

    def test_create_rejects_weak_password(self):
        resp = self.client.post("/users/create/", {"username": "weakling", "password": "short"}, follow=True)
        self.assertFalse(User.objects.filter(username="weakling").exists())
        self.assertContains(resp, "too short")

    def test_delete_user(self):
        u = User.objects.create_user("victim", password="victim-pw-123")
        self.client.post("/users/delete/", {"user_id": u.id})
        self.assertFalse(User.objects.filter(username="victim").exists())

    def test_reset_password(self):
        u = User.objects.create_user("carol", password="carol-old-pw-1")
        self.client.post("/users/reset/", {"user_id": u.id, "password": "carol-new-pw-9"})
        u.refresh_from_db()
        self.assertTrue(u.check_password("carol-new-pw-9"))

    def test_reset_rejects_weak(self):
        u = User.objects.create_user("dave", password="dave-old-pw-11")
        self.client.post("/users/reset/", {"user_id": u.id, "password": "x"})
        u.refresh_from_db()
        self.assertTrue(u.check_password("dave-old-pw-11"))  # unchanged

    def test_logout(self):
        self.client.post("/logout/")
        self.assertEqual(self.client.get("/").status_code, 302)  # back to needing login
