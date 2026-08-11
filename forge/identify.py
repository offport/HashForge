"""Hash identification classifier — HashForge §4.2.

Pure Python, no dependencies, no Django. Given a pasted/dropped dump it:
  * parses mixed input (raw hashes, ``user:hash``, pwdump/secretsdump NTLM lines, ``$...$`` crypt
    strings), one record per line, dropping comments and blanks;
  * returns *ranked* candidate types per hash, each with a confidence and its hashcat ``-m`` mode;
  * never collapses an ambiguous shape to a single answer — a bare 32-char hex string is MD5 *or*
    NTLM *or* MD4 *or* ..., returned in that ranked order for the operator to confirm/override.

Rules are in the spirit of hashid / Name-That-Hash: prefix/structure first (mostly unambiguous),
then bare-hex by length (inherently ambiguous). Ranking within a length reflects what that shape
usually *is* in real engagement data, not the textbook default — most bare 32-hex an operator
pastes came out of an AD dump, so NTLM sits right behind MD5, not buried.
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field

# Well-known constants worth naming outright during identification.
NT_EMPTY = "31d6cfe0d16ae931b73c59d7e0c089c0"   # NT hash of the empty string ("" password)
LM_EMPTY = "aad3b435b51404eeaad3b435b51404ee"   # pwdump placeholder meaning "no LM hash stored"


@dataclass
class Candidate:
    name: str
    hashcat_mode: int | None
    john_format: str | None
    category: str
    confidence: float  # 0..1

    def as_dict(self) -> dict:
        return asdict(self)


@dataclass
class HashRecord:
    raw: str                      # the original line as typed
    value: str                    # the hash actually being identified (after extracting from user:hash etc.)
    username: str = ""
    note: str = ""
    malformed: bool = False
    candidates: list = field(default_factory=list)

    def as_dict(self) -> dict:
        d = asdict(self)
        d["candidates"] = [c.as_dict() for c in self.candidates]
        return d


# ── prefixed / structured formats ─────────────────────────────────────────────────────────────
# (regex, name, hashcat_mode, john_format, category, confidence). First match wins; these shapes
# are distinctive enough that a single high-confidence answer is honest.
_PREFIXED: list[tuple] = [
    # bcrypt: the $2[abxy]$NN$ prefix is effectively unique, so tolerate a slightly short tail
    # (well-known test vectors are sometimes copy-pasted a char short) rather than rejecting on
    # an exact 53 -- a canonical hash is 22-char salt + 31-char checksum.
    (r"^\$2[abxy]?\$[0-9]{2}\$[./A-Za-z0-9]{50,53}$", "bcrypt (Blowfish)", 3200, "bcrypt", "kdf", 0.99),
    (r"^\$1\$[^$]{1,8}\$[./0-9A-Za-z]{22}$", "md5crypt (FreeBSD MD5)", 500, "md5crypt", "kdf", 0.98),
    (r"^\$apr1\$[^$]{1,8}\$[./0-9A-Za-z]{22}$", "Apache apr1 (MD5)", 1600, "md5crypt", "kdf", 0.98),
    (r"^\$5\$(rounds=[0-9]+\$)?[^$]{1,16}\$[./0-9A-Za-z]{43}$", "sha256crypt", 7400, "sha256crypt", "kdf", 0.98),
    (r"^\$6\$(rounds=[0-9]+\$)?[^$]{1,16}\$[./0-9A-Za-z]{86}$", "sha512crypt", 1800, "sha512crypt", "kdf", 0.98),
    (r"^\$(P|H)\$[./0-9A-Za-z]{31}$", "phpass (WordPress / phpBB3)", 400, "phpass", "webapp", 0.97),
    (r"^\$y\$[^$]+\$[^$]+\$[./0-9A-Za-z]+$", "yescrypt", None, "yescrypt", "kdf", 0.9),
    (r"^\$7\$[./0-9A-Za-z]+$", "scrypt", 8900, "scrypt", "kdf", 0.85),
    (r"^\$argon2(id|i|d)\$", "Argon2", 34000, "argon2", "kdf", 0.9),
    (r"^\$pbkdf2-sha256\$", "PBKDF2-HMAC-SHA256 (passlib)", 10900, "pbkdf2-hmac-sha256", "kdf", 0.9),
    (r"^\$pbkdf2-sha512\$", "PBKDF2-HMAC-SHA512 (passlib)", 12100, "pbkdf2-hmac-sha512", "kdf", 0.9),
    (r"^pbkdf2_sha256\$[0-9]+\$", "Django PBKDF2-SHA256", 10000, "django", "webapp", 0.95),
    (r"^\$NT\$[0-9a-fA-F]{32}$", "NTLM", 1000, "nt", "windows", 0.99),
    (r"^\$DCC2\$", "Domain Cached Credentials 2 (mscash2)", 2100, "mscash2", "windows", 0.95),
    (r"^\$krb5tgs\$23\$", "Kerberos 5 TGS-REP etype 23 (Kerberoast)", 13100, "krb5tgs", "kerberos", 0.97),
    (r"^\$krb5asrep\$23\$", "Kerberos 5 AS-REP etype 23 (AS-REP roast)", 18200, "krb5asrep", "kerberos", 0.97),
    (r"^\*[0-9A-Fa-f]{40}$", "MySQL 4.1+ (SHA1(SHA1(pass)))", 300, "mysql-sha1", "database", 0.97),
    (r"^\{SSHA\}[A-Za-z0-9+/=]+$", "Salted SHA-1 (LDAP {SSHA})", 111, "salted-sha1", "ldap", 0.95),
    (r"^\{SHA\}[A-Za-z0-9+/=]+$", "SHA-1 (LDAP {SHA}, Base64)", 101, "nsldap", "ldap", 0.9),
    (r"^\$9\$[./0-9A-Za-z]+$", "Cisco-IOS scrypt (type 9)", 9300, "cisco9", "network", 0.9),
    (r"^\$8\$[./0-9A-Za-z]+$", "Cisco-IOS PBKDF2-SHA256 (type 8)", 9200, "cisco8", "network", 0.9),
    (r"^WPA\*0[12]\*", "WPA-PBKDF2 / PMKID (hashcat 22000)", 22000, "wpapsk", "wifi", 0.95),
    (r"^\$sha1\$[0-9]+\$", "sha1crypt (NetBSD)", 15100, "sha1crypt", "kdf", 0.9),
]
_PREFIXED_COMPILED = [(re.compile(rx), name, mode, john, cat, conf) for rx, name, mode, john, cat, conf in _PREFIXED]

# ── bare hex, by length ───────────────────────────────────────────────────────────────────────
# Inherently ambiguous. Confidence is *relative rank within the length*, not certainty — it sums to
# roughly "how often this shape is really this algorithm."
_HEX_BY_LEN: dict[int, list[tuple]] = {
    16: [("MySQL323 (pre-4.1)", 200, "mysql", "database", 0.4), ("half-MD5 / CRC-family", None, None, "checksum", 0.2)],
    32: [
        ("MD5", 0, "raw-md5", "raw", 0.55),
        ("NTLM", 1000, "nt", "windows", 0.5),
        ("MD4", 900, "raw-md4", "raw", 0.2),
        ("LM", 3000, "lm", "windows", 0.15),
        ("double MD5 — md5(md5(pass))", 2600, None, "raw", 0.12),
        ("RIPEMD-128", None, "ripemd-128", "raw", 0.08),
    ],
    40: [
        ("SHA-1", 100, "raw-sha1", "raw", 0.55),
        ("RIPEMD-160", 6000, "ripemd-160", "raw", 0.15),
        ("double SHA-1 — sha1(sha1(pass))", 4500, None, "raw", 0.12),
        ("Tiger-160", None, "tiger", "raw", 0.08),
    ],
    56: [("SHA-224", 1300, "raw-sha224", "raw", 0.5), ("SHA3-224", 17300, None, "raw", 0.2), ("Keccak-224", 17700, None, "raw", 0.15)],
    64: [
        ("SHA-256", 1400, "raw-sha256", "raw", 0.5),
        ("SHA3-256", 17400, None, "raw", 0.18),
        ("Keccak-256", 17800, None, "raw", 0.12),
        ("GOST R 34.11-94", 6900, "gost", "raw", 0.08),
        ("BLAKE2s-256", None, None, "raw", 0.05),
    ],
    96: [("SHA-384", 10800, "raw-sha384", "raw", 0.55), ("SHA3-384", 17500, None, "raw", 0.2), ("Keccak-384", 17900, None, "raw", 0.15)],
    128: [
        ("SHA-512", 1700, "raw-sha512", "raw", 0.5),
        ("SHA3-512", 17600, None, "raw", 0.18),
        ("Whirlpool", 6100, "whirlpool", "raw", 0.15),
        ("Streebog-512", 11800, None, "raw", 0.08),
    ],
}

_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


def identify_hash(value: str) -> list[Candidate]:
    """Ranked candidate list for a single hash string. Empty list for empty input; a lone
    ``Unknown`` candidate when nothing matches."""
    v = value.strip()
    if not v:
        return []

    # Empty-password NT hash is worth surfacing outright — it's an instant "weak" in the report.
    if v.lower() == NT_EMPTY:
        return [
            Candidate("NTLM — NT hash of empty string (blank password)", 1000, "nt", "windows", 0.97),
            Candidate("MD5", 0, "raw-md5", "raw", 0.2),
        ]

    for rx, name, mode, john, cat, conf in _PREFIXED_COMPILED:
        if rx.match(v):
            return [Candidate(name, mode, john, cat, conf)]

    if _HEX_RE.match(v):
        table = _HEX_BY_LEN.get(len(v))
        if table:
            return [Candidate(n, m, j, c, conf) for (n, m, j, c, conf) in table]

    return [Candidate("Unknown / unsupported format", None, None, "unknown", 0.0)]


# ── dump parsing ──────────────────────────────────────────────────────────────────────────────
_PWDUMP_RE = re.compile(r"^[^:]*:[0-9]+:[0-9a-fA-F]{32}:[0-9a-fA-F]{32}:::?$")


def _record_from_token(token: str) -> HashRecord:
    """Turn one whitespace-delimited token into a HashRecord, extracting username where the shape
    carries one (pwdump/secretsdump, or plain ``user:hash``)."""
    # pwdump / secretsdump: user:rid:LMHASH:NTHASH:::  -> crack the NT hash
    if _PWDUMP_RE.match(token):
        parts = token.split(":")
        user, lm, nt = parts[0], parts[2].lower(), parts[3].lower()
        rec = HashRecord(raw=token, value=parts[3], username=user)
        rec.candidates = identify_hash(parts[3])
        notes = ["pwdump/secretsdump line — identifying the NT hash"]
        if nt == NT_EMPTY:
            notes.append("NT hash is the empty string: this account has a blank password")
        if lm and lm != LM_EMPTY:
            notes.append("a non-empty LM hash is also present (crackable separately as -m 3000)")
        rec.note = "; ".join(notes)
        return rec

    # user:hash  (exactly one colon, right side identifiable, left side a plausible username)
    if token.count(":") == 1:
        left, right = token.split(":", 1)
        if left and right:
            right_cands = identify_hash(right)
            if right_cands and right_cands[0].category != "unknown":
                rec = HashRecord(raw=token, value=right, username=left)
                rec.candidates = right_cands
                return rec

    rec = HashRecord(raw=token, value=token)
    rec.candidates = identify_hash(token)
    return rec


def parse_dump(text: str) -> list[HashRecord]:
    """Parse a whole dump into records. Blank lines and ``#`` comment lines are dropped; any
    trailing whitespace-separated junk on a line (e.g. an inline ``# note``) is ignored, since no
    supported hash format contains whitespace."""
    records: list[HashRecord] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        token = line.split()[0]  # first whitespace-delimited token is the record; rest is a comment
        rec = _record_from_token(token)
        rec.raw = raw_line.rstrip()
        top = rec.candidates[0] if rec.candidates else None
        rec.malformed = top is None or top.category == "unknown"
        records.append(rec)
    return records


def identify_dump(text: str) -> dict:
    """Full identification result for a pasted dump: per-record ranked candidates plus a summary
    ("6 hashes · 4 distinct types") the UI can headline."""
    records = parse_dump(text)
    well_formed = [r for r in records if not r.malformed]
    distinct = {r.candidates[0].name for r in well_formed if r.candidates}
    malformed = len(records) - len(well_formed)

    n = len(records)
    parts = [f"{n} hash{'es' if n != 1 else ''}"]
    if distinct:
        d = len(distinct)
        parts.append(f"{d} distinct type{'s' if d != 1 else ''}")
    if malformed:
        parts.append(f"{malformed} unrecognised")

    return {
        "records": [r.as_dict() for r in records],
        "total": n,
        "malformed": malformed,
        "distinct_types": len(distinct),
        "summary": " · ".join(parts),
    }
