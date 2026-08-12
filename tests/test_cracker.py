"""Crack-runner tests — status-json parsing, result mapping, strength rating (§4.5/§6).

The hashcat subprocess itself isn't invoked here; the pure pieces (args, status parsing, outfile
mapping) are tested directly, and the endpoint's validation is checked without a binary.
"""
import tempfile
from pathlib import Path

from django.test import SimpleTestCase
from .authbase import AuthedTestCase

from forge import cracker


class StrategyArgsTests(SimpleTestCase):
    def test_wordlist_rules_uses_best64(self):
        args = cracker._strategy_args("wordlist_rules", Path("h.txt"), Path("rockyou.txt"))
        self.assertIn("-a", args)
        self.assertEqual(args[args.index("-a") + 1], "0")
        self.assertIn("rules/best64.rule", args)

    def test_hybrid_appends_mask(self):
        args = cracker._strategy_args("hybrid_mask", Path("h.txt"), Path("rockyou.txt"))
        self.assertEqual(args[args.index("-a") + 1], "6")
        self.assertIn("?d?d?d", args)

    def test_brute_force_is_bounded(self):
        args = cracker._strategy_args("brute_force", Path("h.txt"), None)
        self.assertEqual(args[args.index("-a") + 1], "3")
        self.assertIn("--increment-max", args)

    def test_unknown_strategy(self):
        with self.assertRaises(ValueError):
            cracker._strategy_args("nope", Path("h.txt"), None)


class StatusJsonTests(SimpleTestCase):
    def test_progress_speed_recovered(self):
        cracker._set("j", progress=0, speed_hs=0, recovered=0, total=6)
        line = '{"status":3,"progress":[7000000,14000000],"recovered_hashes":[2,6],"devices":[{"device_id":1,"speed":8300000000}]}'
        cracker._apply_status_json("j", line)
        st = cracker.get_status("j")
        self.assertEqual(st["progress"], 50.0)
        self.assertEqual(st["recovered"], 2)
        self.assertEqual(st["speed_hs"], 8300000000)

    def test_malformed_json_ignored(self):
        cracker._set("j2", progress=11)
        cracker._apply_status_json("j2", "{not json")
        self.assertEqual(cracker.get_status("j2")["progress"], 11)


class ReadCrackedTests(SimpleTestCase):
    def test_maps_and_rates(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "cracked.txt"
            out.write_text("5f4dcc3b5aa765d61d8327deb882cf99:password\n")
            res = cracker._read_cracked(out, ["5f4dcc3b5aa765d61d8327deb882cf99", "deadbeef"], "wordlist_rules")
            self.assertEqual(len(res), 1)
            self.assertEqual(res[0]["plain"], "password")
            self.assertEqual(res[0]["strength"], "weak")  # wordlist-cracked -> weak

    def test_brute_force_rates_strong(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "cracked.txt"
            out.write_text("abc123:Zx9!\n")
            res = cracker._read_cracked(out, ["abc123"], "brute_force")
            self.assertEqual(res[0]["strength"], "strong")

    def test_empty_password_always_weak(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "cracked.txt"
            out.write_text("31d6cfe0d16ae931b73c59d7e0c089c0:\n")
            res = cracker._read_cracked(out, ["31d6cfe0d16ae931b73c59d7e0c089c0"], "brute_force")
            self.assertEqual(res[0]["plain"], "")
            self.assertEqual(res[0]["strength"], "weak")

    def test_hex_wrapped_plain_decoded(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "p.pot"
            out.write_text("abc:$HEX[70c3a4737377]\n")  # "pässw" bytes
            res = cracker._read_cracked(out, ["abc"], "wordlist_rules")
            self.assertEqual(res[0]["plain"], "pässw")

    def test_no_potfile(self):
        self.assertEqual(cracker._read_cracked(Path("/no/such/p.pot"), ["x"], "wordlist_rules"), [])


class EndpointValidationTests(AuthedTestCase):
    def test_missing_hashes(self):
        resp = self.client.post("/api/crack/", data={"mode": 0, "strategy": "wordlist_rules", "hashes": []},
                                content_type="application/json")
        self.assertEqual(resp.status_code, 400)

    def test_bad_strategy(self):
        resp = self.client.post("/api/crack/", data={"mode": 0, "strategy": "nope", "hashes": ["x"]},
                                content_type="application/json")
        self.assertEqual(resp.status_code, 400)

    def test_status_unknown_job(self):
        self.assertEqual(self.client.get("/api/crack/status/?job=x").status_code, 404)
