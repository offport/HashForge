"""Wordlist catalog + background downloader tests (§9)."""
import io
import tempfile
from pathlib import Path
from unittest import mock

from django.test import SimpleTestCase
from .authbase import AuthedTestCase

from forge import downloads, wordlist_catalog


class CatalogTests(SimpleTestCase):
    def test_every_entry_is_well_formed(self):
        for e in wordlist_catalog.CATALOG:
            for key in ("id", "name", "filename", "description", "repo", "repo_url", "url", "size"):
                self.assertIn(key, e, f"{e.get('id')} missing {key}")
            self.assertGreater(e["size"], 0)
            self.assertTrue(e["url"].startswith("https://"))

    def test_ids_are_unique(self):
        ids = [e["id"] for e in wordlist_catalog.CATALOG]
        self.assertEqual(len(ids), len(set(ids)))

    def test_lookup_by_id(self):
        self.assertEqual(wordlist_catalog.CATALOG_BY_ID["rockyou-full"]["filename"], "rockyou.txt")


class _FakeResponse:
    """Minimal urlopen() context-manager stand-in that streams a fixed payload."""
    def __init__(self, payload: bytes):
        self._buf = io.BytesIO(payload)
        self.headers = {"Content-Length": str(len(payload))}

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self, n):
        return self._buf.read(n)


class DownloadManagerTests(SimpleTestCase):
    def test_safe_name_strips_paths(self):
        self.assertEqual(downloads._safe_name("../../etc/passwd"), "passwd")
        self.assertEqual(downloads._safe_name("sub/dir/list.txt"), "list.txt")

    def test_run_writes_file_and_reports_done(self):
        payload = b"password\n123456\nqwerty\n" * 1000
        entry = {"filename": "mini.txt", "url": "https://example.test/mini.txt", "size": len(payload)}
        with tempfile.TemporaryDirectory() as d:
            with mock.patch("forge.downloads.urllib.request.urlopen", return_value=_FakeResponse(payload)):
                downloads._run("job1", entry, Path(d))
            prog = downloads.get_progress("job1")
            self.assertEqual(prog["status"], "done")
            self.assertEqual(prog["downloaded"], len(payload))
            written = Path(d) / "mini.txt"
            self.assertTrue(written.is_file())
            self.assertEqual(written.read_bytes(), payload)
            # no leftover .part file
            self.assertFalse((Path(d) / "mini.txt.part").exists())

    def test_run_records_error_and_leaves_no_partial(self):
        entry = {"filename": "boom.txt", "url": "https://example.test/boom.txt", "size": 10}
        with tempfile.TemporaryDirectory() as d:
            with mock.patch("forge.downloads.urllib.request.urlopen", side_effect=OSError("network down")):
                downloads._run("job2", entry, Path(d))
            prog = downloads.get_progress("job2")
            self.assertEqual(prog["status"], "error")
            self.assertIn("network down", prog["error"])
            self.assertFalse((Path(d) / "boom.txt").exists())
            self.assertFalse((Path(d) / "boom.txt.part").exists())

    def test_unknown_job_progress_is_none(self):
        self.assertIsNone(downloads.get_progress("nope-nope"))


class EndpointTests(AuthedTestCase):
    def test_catalog_endpoint_flags_on_disk(self):
        resp = self.client.get("/api/wordlists/catalog/")
        self.assertEqual(resp.status_code, 200)
        entries = resp.json()["entries"]
        self.assertEqual(len(entries), len(wordlist_catalog.CATALOG))
        self.assertIn("downloaded", entries[0])

    def test_download_rejects_unknown_id(self):
        resp = self.client.post("/api/wordlists/download/", data={"id": "does-not-exist"},
                                content_type="application/json")
        self.assertEqual(resp.status_code, 404)

    def test_progress_unknown_job_404(self):
        self.assertEqual(self.client.get("/api/wordlists/progress/?job=x").status_code, 404)
