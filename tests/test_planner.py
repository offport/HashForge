"""Attack-planner tests — keyspace/ETA math and hash-type-aware strategy selection (§4.4)."""
from unittest import mock

from django.test import SimpleTestCase
from .authbase import AuthedTestCase

from forge import planner


class EtaMathTests(SimpleTestCase):
    def test_bruteforce_keyspace_sums_lengths(self):
        # charset 2, max_len 2 -> 2 + 4 = 6
        self.assertEqual(planner.bruteforce_keyspace(2, 2), 6)

    def test_eta_seconds(self):
        self.assertEqual(planner.eta_seconds(1000, 100), 10)
        self.assertEqual(planner.eta_seconds(1000, 0), float("inf"))

    def test_format_eta_buckets(self):
        self.assertEqual(planner.format_eta(0.5), "instant")
        self.assertEqual(planner.format_eta(30), "~30 sec")
        self.assertIn("min", planner.format_eta(600))
        self.assertIn("hrs", planner.format_eta(3600 * 5))
        self.assertIn("days", planner.format_eta(86400 * 5))
        self.assertIn("years", planner.format_eta(planner._YEAR * 5))
        self.assertEqual(planner.format_eta(float("inf")), "unknown")


class PlanTests(SimpleTestCase):
    def test_fast_hash_brute_force_available(self):
        # MD5 at 60 GH/s
        p = planner.plan(0, 60e9, 14_000_000)
        bf = [s for s in p["strategies"] if s["id"] == "brute_force"][0]
        self.assertTrue(bf["available"])
        self.assertEqual(p["recommended"], "wordlist_rules")

    def test_slow_hash_brute_force_refused(self):
        # bcrypt at 72k H/s
        p = planner.plan(3200, 72000, 14_000_000)
        bf = [s for s in p["strategies"] if s["id"] == "brute_force"][0]
        self.assertFalse(bf["available"])
        self.assertEqual(bf["viability"], "infeasible")
        self.assertTrue(any("slow" in n.lower() for n in p["notes"]))

    def test_no_wordlist_disables_wordlist_strategies(self):
        p = planner.plan(0, 60e9, None)
        wr = [s for s in p["strategies"] if s["id"] == "wordlist_rules"][0]
        self.assertFalse(wr["available"])
        self.assertTrue(any("no wordlist" in n.lower() for n in p["notes"]))

    def test_no_speed_notes_missing_benchmark(self):
        p = planner.plan(0, 0, 14_000_000)
        self.assertTrue(any("benchmark" in n.lower() for n in p["notes"]))

    def test_three_strategies_always(self):
        self.assertEqual(len(planner.plan(1000, 1e9, 1000)["strategies"]), 3)

    def test_full_rockyou_scale_wordlist_gives_real_eta(self):
        # 14.3M-line rockyou at MD5/60GH/s -> wordlist+rules must produce a concrete ETA, not the
        # "pick a wordlist" placeholder (regression: a huge wordlist with no line count broke this).
        p = planner.plan(0, 60e9, 14_344_391)
        wr = [s for s in p["strategies"] if s["id"] == "wordlist_rules"][0]
        self.assertTrue(wr["available"])
        self.assertNotEqual(wr["eta"], "pick a wordlist")
        self.assertGreater(wr["keyspace"], 14_000_000)  # lines x best64 rules

    def test_zero_lines_treated_as_no_wordlist(self):
        wr = [s for s in planner.plan(0, 60e9, 0)["strategies"] if s["id"] == "wordlist_rules"][0]
        self.assertFalse(wr["available"])


class BenchmarkCacheTests(SimpleTestCase):
    def test_cached_after_first_call(self):
        from forge import engine
        engine._bench_cache.clear()
        fake = {"available": True, "reason": "", "speeds": {0: 6e10}}
        with mock.patch("forge.engine.is_available", return_value=True), \
             mock.patch("forge.engine.benchmark", return_value=fake) as bench:
            r1 = engine.benchmark_cached([0])
            r2 = engine.benchmark_cached([0])  # served from cache, no second hashcat call
        self.assertEqual(r1["speeds"][0], 6e10)
        self.assertEqual(r2["speeds"][0], 6e10)
        self.assertEqual(bench.call_count, 1)


class EndpointTests(AuthedTestCase):
    def test_plan_endpoint(self):
        with mock.patch("forge.engine.benchmark_cached", return_value={"available": True, "reason": "", "speeds": {0: 6e10}}):
            resp = self.client.post("/api/plan/", data={"mode": 0, "wordlist_lines": 1000000},
                                    content_type="application/json")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(len(resp.json()["strategies"]), 3)

    def test_benchmark_endpoint_rejects_empty(self):
        resp = self.client.post("/api/benchmark/", data={"modes": []}, content_type="application/json")
        self.assertEqual(resp.status_code, 400)

    def test_upload_rejects_missing_file(self):
        self.assertEqual(self.client.post("/api/wordlists/upload/").status_code, 400)
