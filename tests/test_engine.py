"""hashcat engine-wrapper tests.

The parsers are exercised against representative fixtures written to match hashcat's documented
human-readable output layout -- so they pass whether or not hashcat is installed on the box running
the tests. (hashcat isn't required to develop HashForge; only to actually crack.) The fixtures are
synthetic examples of the *format*, not captured from a specific hashcat release.
"""
import time
from unittest import mock

from django.test import SimpleTestCase

from forge import engine

BACKEND_I_FIXTURE = """OpenCL Info:
============

OpenCL Platform ID #1
  Vendor..: NVIDIA Corporation
  Name....: NVIDIA CUDA
  Version.: OpenCL 3.0 CUDA 12.2.148

  Backend Device ID #1
    Type...........: GPU
    Vendor.ID......: 32
    Vendor.........: NVIDIA Corporation
    Name...........: NVIDIA GeForce RTX 3080
    Processor(s)...: 68
    Clock..........: 1710
    Memory.Total...: 10240 MB (limited to 2560 MB allocatable in one block)
    Memory.Free....: 9800 MB

  Backend Device ID #2
    Type...........: CPU
    Vendor.........: GenuineIntel
    Name...........: 12th Gen Intel(R) Core(TM) i7-12700K
    Processor(s)...: 20
    Clock..........: 3600
    Memory.Total...: 32000 MB
    Memory.Free....: 18000 MB
"""

BENCH_FIXTURE = """hashcat (v6.2.6) starting in benchmark mode

Hashmode: 0 - MD5

Speed.#1.........: 68000.5 MH/s (48.11ms) @ Accel:512 Loops:1024 Thr:256 Vec:8
Speed.#2.........:  2000.0 MH/s (52.00ms) @ Accel:256 Loops:512 Thr:64 Vec:4
Speed.#*.........: 70000.5 MH/s

Hashmode: 3200 - bcrypt $2*$, Blowfish (Unix)

Speed.#1.........:    72345 H/s (44.20ms) @ Accel:8 Loops:32 Thr:16 Vec:1
"""


class SpeedParsingTests(SimpleTestCase):
    def test_units(self):
        self.assertEqual(engine.parse_speed("1", "H/s"), 1)
        self.assertEqual(engine.parse_speed("1", "kH/s"), 1e3)
        self.assertEqual(engine.parse_speed("12345.6", "MH/s"), 12345.6e6)
        self.assertEqual(engine.parse_speed("2", "GH/s"), 2e9)


class BackendInfoTests(SimpleTestCase):
    def test_parses_two_devices(self):
        devs = engine.parse_backend_info(BACKEND_I_FIXTURE)
        self.assertEqual(len(devs), 2)

    def test_gpu_fields(self):
        gpu = engine.parse_backend_info(BACKEND_I_FIXTURE)[0]
        self.assertEqual(gpu["type"], "GPU")
        self.assertEqual(gpu["name"], "NVIDIA GeForce RTX 3080")
        self.assertEqual(gpu["processors"], 68)
        self.assertEqual(gpu["clock_mhz"], 1710)
        self.assertEqual(gpu["memory_total_mb"], 10240)
        self.assertEqual(gpu["memory_free_mb"], 9800)

    def test_cpu_device_typed(self):
        cpu = engine.parse_backend_info(BACKEND_I_FIXTURE)[1]
        self.assertEqual(cpu["type"], "CPU")

    def test_empty_input(self):
        self.assertEqual(engine.parse_backend_info(""), [])


class BenchmarkParsingTests(SimpleTestCase):
    def test_total_line_wins(self):
        speeds = engine.parse_benchmark(BENCH_FIXTURE)
        # MD5 total line = 70000.5 MH/s
        self.assertAlmostEqual(speeds[0], 70000.5e6)

    def test_single_device_summed(self):
        speeds = engine.parse_benchmark(BENCH_FIXTURE)
        # bcrypt had only a per-device line, no total -> that value stands
        self.assertAlmostEqual(speeds[3200], 72345.0)

    def test_no_modes(self):
        self.assertEqual(engine.parse_benchmark("no benchmark here"), {})

    def test_single_mode_without_hashmode_header(self):
        # `hashcat -b -m 0` prints Speed lines with no "Hashmode:" header; the caller supplies the
        # mode via default_mode.
        out = "Speed.#1.........:  8267.3 MH/s (47.69ms) @ Accel:512 Loops:512 Thr:256 Vec:1\n"
        speeds = engine.parse_benchmark(out, default_mode=0)
        self.assertAlmostEqual(speeds[0], 8267.3e6, delta=1)


class AvailabilityTests(SimpleTestCase):
    def test_enumerate_devices_shape(self):
        # Whether or not hashcat is installed, this must return the documented dict shape.
        info = engine.enumerate_devices()
        self.assertIn("available", info)
        self.assertIn("devices", info)
        self.assertIsInstance(info["devices"], list)

    def test_benchmark_shape_without_crash(self):
        result = engine.benchmark([0])
        self.assertIn("available", result)
        self.assertIn("speeds", result)


class DeviceCacheTests(SimpleTestCase):
    def setUp(self):
        engine._devices_cache = None
        engine._devices_filling = False

    def tearDown(self):
        engine._devices_cache = None
        engine._devices_filling = False

    def test_first_call_is_pending_then_fills_in_background(self):
        canned = {"available": True, "reason": "", "devices": [{"type": "GPU", "name": "RTX"}]}
        with mock.patch("forge.engine.is_available", return_value=True), \
             mock.patch("forge.engine.enumerate_devices", return_value=canned):
            first = engine.enumerate_devices_cached()
            self.assertTrue(first["pending"])          # non-blocking: returns immediately
            self.assertEqual(first["devices"], [])
            for _ in range(60):                        # let the background worker fill the cache
                if engine._devices_cache is not None:
                    break
                time.sleep(0.05)
            second = engine.enumerate_devices_cached()
            self.assertFalse(second.get("pending", False))
            self.assertEqual(second["devices"][0]["name"], "RTX")

    def test_unavailable_is_not_pending(self):
        with mock.patch("forge.engine.is_available", return_value=False):
            r = engine.enumerate_devices_cached()
        self.assertFalse(r["available"])
        self.assertFalse(r["pending"])
