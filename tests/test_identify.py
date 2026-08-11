"""Identification classifier tests — the core the whole module hangs off (spec §7, §9)."""
from django.test import SimpleTestCase

from forge import identify

# The exact sample dump from spec §5.
SAMPLE = """5f4dcc3b5aa765d61d8327deb882cf99                                              # MD5  -> "password"
098f6bcd4621d373cade4e832627b4f6                                              # MD5  -> "test"
7c6a180b36896a0a8c02787eeafb0e4c                                              # MD5  -> "password1"
$2y$10$N9qo8uLOickgxDdF2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17                    # bcrypt
$1$salt$qJH7.N4xYta3aEG/dfqo/0                                                 # md5crypt -> "hello123"
admin:1001:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::  # NTLM -> empty password"""


class SingleHashTests(SimpleTestCase):
    def _top(self, h):
        c = identify.identify_hash(h)
        return c[0]

    def test_bcrypt(self):
        top = self._top("$2y$10$N9qo8uLOickgxDdF2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17")
        self.assertEqual(top.hashcat_mode, 3200)
        self.assertIn("bcrypt", top.name.lower())

    def test_md5crypt(self):
        self.assertEqual(self._top("$1$salt$qJH7.N4xYta3aEG/dfqo/0").hashcat_mode, 500)

    def test_sha512crypt(self):
        h = "$6$rounds=5000$usesomesillyness$D4IrlHatmyF5cvJHgWZ3lqmCr4vDkKzGZDf.RgHFn4y0PW.4Q2FdxjMY6bxQp8LcRg6qLPTr/GHIdsprIx5NL/"
        self.assertEqual(self._top(h).hashcat_mode, 1800)

    def test_ntlm_explicit_prefix(self):
        self.assertEqual(self._top("$NT$b4b9b02e6f09a9bd760f388b67351e2b").hashcat_mode, 1000)

    def test_mysql41(self):
        self.assertEqual(self._top("*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19").hashcat_mode, 300)

    def test_empty_nt_hash_flagged_as_ntlm(self):
        c = identify.identify_hash(identify.NT_EMPTY)
        self.assertEqual(c[0].hashcat_mode, 1000)
        self.assertIn("empty", c[0].name.lower())

    def test_bare_32hex_is_ambiguous_md5_then_ntlm(self):
        c = identify.identify_hash("5f4dcc3b5aa765d61d8327deb882cf99")
        names = [x.name for x in c]
        self.assertEqual(c[0].name, "MD5")
        self.assertIn("NTLM", names)          # ambiguity surfaced, not hidden
        self.assertGreater(len(c), 2)

    def test_bare_40hex_is_sha1_top(self):
        self.assertEqual(identify.identify_hash("a" * 40)[0].name, "SHA-1")

    def test_bare_64hex_is_sha256_top(self):
        self.assertEqual(identify.identify_hash("a" * 64)[0].hashcat_mode, 1400)

    def test_unknown_shape(self):
        c = identify.identify_hash("not-a-hash-at-all!!")
        self.assertEqual(c[0].category, "unknown")


class DumpParsingTests(SimpleTestCase):
    def test_sample_dump_summary_and_count(self):
        res = identify.identify_dump(SAMPLE)
        self.assertEqual(res["total"], 6)
        self.assertEqual(res["malformed"], 0)  # every sample line must be recognised

    def test_pwdump_line_extracts_nt_and_username(self):
        res = identify.identify_dump(
            "admin:1001:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::"
        )
        rec = res["records"][0]
        self.assertEqual(rec["username"], "admin")
        self.assertEqual(rec["value"], "31d6cfe0d16ae931b73c59d7e0c089c0")
        self.assertEqual(rec["candidates"][0]["hashcat_mode"], 1000)
        self.assertIn("blank password", rec["note"].lower())

    def test_pwdump_flags_present_lm_hash(self):
        res = identify.identify_dump(
            "u:1002:aad3b435b51404ee0102030405060708:31d6cfe0d16ae931b73c59d7e0c089c0:::"
        )
        self.assertIn("lm hash", res["records"][0]["note"].lower())

    def test_user_hash_split(self):
        res = identify.identify_dump("bob:5f4dcc3b5aa765d61d8327deb882cf99")
        rec = res["records"][0]
        self.assertEqual(rec["username"], "bob")
        self.assertEqual(rec["value"], "5f4dcc3b5aa765d61d8327deb882cf99")

    def test_comments_and_blanks_dropped(self):
        res = identify.identify_dump("# a comment\n\n5f4dcc3b5aa765d61d8327deb882cf99\n\n  # another")
        self.assertEqual(res["total"], 1)

    def test_inline_comment_after_hash_ignored(self):
        res = identify.identify_dump("5f4dcc3b5aa765d61d8327deb882cf99   # this is MD5")
        self.assertEqual(res["records"][0]["value"], "5f4dcc3b5aa765d61d8327deb882cf99")

    def test_distinct_type_count(self):
        # md5 x1, bcrypt x1 -> 2 distinct
        res = identify.identify_dump(
            "5f4dcc3b5aa765d61d8327deb882cf99\n$2y$10$N9qo8uLOickgxDdF2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17"
        )
        self.assertEqual(res["distinct_types"], 2)
