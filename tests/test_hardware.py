"""Machine profiler tests (§4.3). CPU/RAM come from psutil (always present); GPU degrades to a
reason string when hashcat is absent; wordlist scanning is exercised against a temp dir."""
import tempfile
from pathlib import Path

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
