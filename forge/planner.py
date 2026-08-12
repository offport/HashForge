"""Attack strategy planner — HashForge §4.4, build-order step 5.

Turns a confirmed hash mode + the machine's *measured* benchmark speed + a chosen wordlist into
three ranked strategy cards, each with a real ETA (keyspace ÷ speed). Hash-type-aware: for slow
hashes (bcrypt, WPA, the crypt KDFs) brute force is flagged non-viable and wordlist+rules is
recommended, because the brute-force ETA is astronomical. All keyspace/ETA math here is pure and
unit-tested; the live speed comes from engine.benchmark().

Representative attack parameters (documented so the ETAs are honest about what they assume):
  * Wordlist + rules — rockyou/xato × best64 (77 rules).
  * Hybrid mask      — wordlist × 3 appended digits (?d?d?d = 1,000).
  * Brute force      — full ?a charset (95) up to length 8.
"""
from __future__ import annotations

# best64 is hashcat's default go-to rule set.
BEST64_RULES = 77
# Hybrid: wordlist with three appended digits.
HYBRID_MASK_KEYSPACE = 1_000          # ?d?d?d
# Brute force: printable ASCII, up to 8 chars.
BRUTE_CHARSET = 95                    # ?a
BRUTE_MAX_LEN = 8

# Modes where brute force is hopeless (slow KDFs / salted iterated hashes). Hashcat -m numbers.
SLOW_MODES = {
    500,    # md5crypt
    1600,   # apache apr1
    1800,   # sha512crypt
    7400,   # sha256crypt
    3200,   # bcrypt
    400,    # phpass
    2100,   # DCC2
    22000,  # WPA
    8900,   # scrypt
    9200, 9300,      # Cisco8/9
    10000,  # Django PBKDF2
    10900, 12100,    # PBKDF2-HMAC
    15100,  # sha1crypt
    34000,  # argon2
}

# A year in seconds; past a few of these an ETA is effectively "never."
_YEAR = 365 * 24 * 3600


def bruteforce_keyspace(charset: int = BRUTE_CHARSET, max_len: int = BRUTE_MAX_LEN) -> int:
    """Total candidates for a full mask of `charset` symbols up to `max_len`: Σ charset^i."""
    return sum(charset ** i for i in range(1, max_len + 1))


def eta_seconds(keyspace: int, speed_hs: float) -> float:
    """Seconds to exhaust `keyspace` at `speed_hs` hashes/sec. inf if speed is unknown/zero."""
    if not speed_hs or speed_hs <= 0:
        return float("inf")
    return keyspace / speed_hs


def format_eta(seconds: float) -> str:
    if seconds == float("inf"):
        return "unknown"
    if seconds < 1:
        return "instant"
    if seconds < 90:
        return f"~{round(seconds)} sec"
    minutes = seconds / 60
    if minutes < 90:
        return f"~{round(minutes)} min"
    hours = minutes / 60
    if hours < 48:
        return f"~{round(hours)} hrs"
    days = hours / 24
    if days < 365:
        return f"~{round(days)} days"
    years = seconds / _YEAR
    if years < 1000:
        return f"~{round(years)} years"
    if years < 1e6:
        return "centuries"
    return "infeasible"


def _viability(seconds: float) -> str:
    if seconds == float("inf"):
        return "unknown"
    if seconds <= 3600:
        return "fast"
    if seconds <= 7 * 24 * 3600:
        return "feasible"
    if seconds <= _YEAR:
        return "slow"
    return "infeasible"


def plan(mode: int | None, speed_hs: float, wordlist_lines: int | None) -> dict:
    """Build the three strategy cards for a mode at a measured speed, given the chosen wordlist's
    size. Returns {'strategies': [...], 'recommended': id, 'notes': [...]}."""
    slow_hash = mode in SLOW_MODES
    notes: list[str] = []
    strategies: list[dict] = []

    have_wl = bool(wordlist_lines)
    wl = wordlist_lines or 0

    # 1) Wordlist + rules
    wr_keyspace = wl * BEST64_RULES
    wr_secs = eta_seconds(wr_keyspace, speed_hs) if have_wl else float("inf")
    strategies.append({
        "id": "wordlist_rules",
        "name": "Wordlist + rules",
        "detail": "wordlist × best64. Fast; catches the low-hanging weak passwords first.",
        "keyspace": wr_keyspace,
        "eta_seconds": wr_secs,
        "eta": format_eta(wr_secs) if have_wl else "pick a wordlist",
        "viability": _viability(wr_secs) if have_wl else "unknown",
        "available": have_wl,
    })

    # 2) Hybrid mask
    hy_keyspace = wl * HYBRID_MASK_KEYSPACE
    hy_secs = eta_seconds(hy_keyspace, speed_hs) if have_wl else float("inf")
    strategies.append({
        "id": "hybrid_mask",
        "name": "Hybrid mask",
        "detail": "wordlist then appended digit/symbol masks (?d?d?d). Good coverage-to-cost.",
        "keyspace": hy_keyspace,
        "eta_seconds": hy_secs,
        "eta": format_eta(hy_secs) if have_wl else "pick a wordlist",
        "viability": _viability(hy_secs) if have_wl else "unknown",
        "available": have_wl,
    })

    # 3) Brute force
    bf_keyspace = bruteforce_keyspace()
    bf_secs = eta_seconds(bf_keyspace, speed_hs)
    bf_viability = _viability(bf_secs)
    bf_detail = f"?a?a?a… up to {BRUTE_MAX_LEN}. Exhaustive"
    if slow_hash or bf_viability == "infeasible":
        bf_detail += " — not viable on this hash type; the ETA is astronomical."
    else:
        bf_detail += " — only worth it on fast hashes like these."
    strategies.append({
        "id": "brute_force",
        "name": "Brute force",
        "detail": bf_detail,
        "keyspace": bf_keyspace,
        "eta_seconds": bf_secs,
        "eta": format_eta(bf_secs),
        "viability": "infeasible" if slow_hash else bf_viability,
        "available": not slow_hash and bf_viability != "infeasible",
    })

    if slow_hash:
        notes.append("This is a slow / salted hash — steer toward wordlist + rules; brute force is off the table.")
    if not have_wl:
        notes.append("No wordlist selected — download or upload one to get wordlist/hybrid ETAs.")
    if not speed_hs:
        notes.append("No benchmark available (hashcat not installed?) — ETAs can't be computed.")

    return {
        "mode": mode,
        "speed_hs": speed_hs,
        "wordlist_lines": wordlist_lines,
        "strategies": strategies,
        "recommended": "wordlist_rules",  # always: catch the weak passwords first, cheapest win
        "notes": notes,
    }
