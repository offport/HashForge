"""Machine profiler tests (§4.3). CPU/RAM come from psutil (always present); GPU degrades to a
reason string when hashcat is absent; wordlist scanning is exercised against a temp dir."""
import tempfile
from pathlib import Path
from unittest import mock

from django.test import SimpleTestCase

from forge import hardware


class ProfileTests(SimpleTestCase):
    def test_cpu_info_shape(self):
        cpu = hardware.cpu_info()
        self.assertIn("logical_cores", cpu)
        self.assertGreaterEqual(cpu["logical_cores"], 1)
        self.assertIn("load_percent", cpu)

    def test_memory_info_shape(self):
        mem = hardware.memory_info()
        self.assertGreater(mem["total_mb"], 0)
        self.assertGreaterEqual(mem["used_percent"], 0)

    def test_gpu_info_carries_availability(self):
        gpu = hardware.gpu_info()
        self.assertIn("available", gpu)
        self.assertIn("gpus", gpu)

    def test_full_profile_shape(self):
        p = hardware.profile([])
        for key in ("hashcat", "cpu", "memory", "gpu", "wordlists", "platform"):
            self.assertIn(key, p)


class WordlistScanTests(SimpleTestCase):
    def test_scans_and_counts_lines(self):
        with tempfile.TemporaryDirectory() as d:
            wl = Path(d) / "rockyou-mini.txt"
            wl.write_text("password\n123456\nqwerty\n")
            (Path(d) / "notes.md").write_text("ignore me")  # wrong extension, skipped
            found = hardware.wordlists([Path(d)])
            self.assertEqual(len(found), 1)
            self.assertEqual(found[0]["name"], "rockyou-mini.txt")
            self.assertEqual(found[0]["lines"], 3)
            self.assertTrue(found[0]["lines_exact"])

    def test_missing_dir_is_ignored(self):
        self.assertEqual(hardware.wordlists([Path("/no/such/dir/hf")]), [])


class LineCountTests(SimpleTestCase):
    def setUp(self):
        hardware._line_cache.clear()

    def test_small_file_exact(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "small.txt"
            f.write_bytes(b"a\n" * 100)
            count, exact = hardware._count_lines(f, f.stat().st_size)
            self.assertEqual(count, 100)
            self.assertTrue(exact)

    def test_large_file_estimated_and_close(self):
        # Force the "large" path by lowering the exact-count cap, so a modest file gets estimated.
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "big.txt"
            f.write_bytes(b"password\n" * 50000)  # 50k lines, 9 bytes each
            size = f.stat().st_size
            with mock.patch("forge.hardware._EXACT_COUNT_CAP", 1024), \
                 mock.patch("forge.hardware._SAMPLE_BYTES", 4096):
                count, exact = hardware._count_lines(f, size)
            self.assertFalse(exact)
            self.assertAlmostEqual(count, 50000, delta=2000)  # estimate within ~4%

    def test_empty_file(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "empty.txt"
            f.write_bytes(b"")
            count, exact = hardware._count_lines(f, 0)
            self.assertEqual(count, 0)
            self.assertTrue(exact)

    def test_count_is_cached_by_path_size_mtime(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "w.txt"
            f.write_bytes(b"a\n" * 10)
            st = f.stat()
            with mock.patch("forge.hardware._count_lines", return_value=(10, True)) as counter:
                hardware._cached_count(f, st.st_size, st.st_mtime)
                hardware._cached_count(f, st.st_size, st.st_mtime)  # served from cache
            self.assertEqual(counter.call_count, 1)
