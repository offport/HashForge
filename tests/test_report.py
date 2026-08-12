"""PDF report tests (§4.6)."""
from django.test import SimpleTestCase
from .authbase import AuthedTestCase

from forge import report

FINDINGS = [
    {"hash": "5f4dcc3b5aa765d61d8327deb882cf99", "type": "MD5", "username": "", "plain": "password", "strength": "weak"},
    {"hash": "31d6cfe0d16ae931b73c59d7e0c089c0", "type": "NTLM", "username": "admin", "plain": "", "strength": "weak"},
    {"hash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "type": "MD5", "username": "", "plain": None, "strength": "uncracked"},
]


class BuildReportTests(SimpleTestCase):
    def test_renders_a_pdf(self):
        buf = report.build_report("Q3 Assessment", "wordlist_rules", FINDINGS)
        data = buf.read()
        self.assertTrue(data.startswith(b"%PDF"))
        self.assertGreater(len(data), 1000)

    def test_empty_password_and_uncracked_are_handled(self):
        # must not raise on plain="" or plain=None
        report.build_report("t", "brute_force", FINDINGS)

    def test_duration_formatting(self):
        self.assertEqual(report._fmt_duration(0.4), "<1s")
        self.assertEqual(report._fmt_duration(12.3), "12.3s")
        self.assertEqual(report._fmt_duration(90), "1m 30s")
        self.assertEqual(report._fmt_duration(3720), "1h 2m")

    def test_html_is_escaped(self):
        nasty = [{"hash": "x", "type": "MD5", "username": "<script>", "plain": "<b>pw</b>", "strength": "weak"}]
        buf = report.build_report("t", "wordlist_rules", nasty)
        self.assertTrue(buf.read().startswith(b"%PDF"))


class ReportEndpointTests(AuthedTestCase):
    def test_endpoint_returns_pdf(self):
        resp = self.client.post("/api/report/", data={"title": "T", "strategy": "wordlist_rules", "findings": FINDINGS},
                                content_type="application/json")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp["Content-Type"], "application/pdf")

    def test_endpoint_rejects_empty_findings(self):
        resp = self.client.post("/api/report/", data={"findings": []}, content_type="application/json")
        self.assertEqual(resp.status_code, 400)
