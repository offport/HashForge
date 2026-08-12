"""Shared base for tests that hit HTTP endpoints — now that LoginRequiredMiddleware protects the
whole app, an endpoint test needs an authenticated client."""
from django.contrib.auth.models import User
from django.test import TestCase


class AuthedTestCase(TestCase):
    def setUp(self):
        super().setUp()
        self.user = User.objects.create_user("tester", password="tester-pw-12345")
        self.client.force_login(self.user)
