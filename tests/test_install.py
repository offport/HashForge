"""hashcat detection + install-guidance tests (§4.3)."""
from unittest import mock

from django.test import SimpleTestCase
from .authbase import AuthedTestCase

from forge import install_help


class DetectOsTests(SimpleTestCase):
    def test_windows(self):
        with mock.patch("forge.install_help.platform.system", return_value="Windows"):
            self.assertEqual(install_help.detect_os(), "windows")

    def test_macos(self):
        with mock.patch("forge.install_help.platform.system", return_value="Darwin"):
            self.assertEqual(install_help.detect_os(), "darwin")

    def test_linux_default(self):
        with mock.patch("forge.install_help.platform.system", return_value="Linux"):
            self.assertEqual(install_help.detect_os(), "linux")


class StatusShapeTests(SimpleTestCase):
    def test_status_when_absent(self):
        with mock.patch("forge.install_help.engine.version", return_value=None), \
             mock.patch("forge.install_help.engine.hashcat_path", return_value=None):
            s = install_help.hashcat_status()
        self.assertFalse(s["available"])
        self.assertIsNone(s["version"])
        # install guidance must be present with all three OS option sets and a detected OS
        self.assertIn(s["install"]["detected_os"], ("windows", "darwin", "linux"))
        for os_key in ("windows", "darwin", "linux"):
            self.assertIn(os_key, s["install"]["options"])
            self.assertTrue(s["install"]["options"][os_key]["steps"])

    def test_status_when_present(self):
        with mock.patch("forge.install_help.engine.version", return_value="v6.2.6"), \
             mock.patch("forge.install_help.engine.hashcat_path", return_value="/usr/bin/hashcat"):
            s = install_help.hashcat_status()
        self.assertTrue(s["available"])
        self.assertEqual(s["version"], "v6.2.6")

    def test_every_step_has_a_command(self):
        for opt in install_help.INSTALL_OPTIONS.values():
            for step in opt["steps"]:
                self.assertTrue(step["cmd"])
                self.assertTrue(step["note"])


class EndpointTests(AuthedTestCase):
    def test_hashcat_endpoint_returns_status(self):
        with mock.patch("forge.install_help.engine.version", return_value=None), \
             mock.patch("forge.install_help.engine.hashcat_path", return_value=None):
            resp = self.client.get("/api/hashcat/")
        self.assertEqual(resp.status_code, 200)
        self.assertIn("install", resp.json())
