"""Curated wordlist catalog — HashForge §9 (wordlist management).

A vetted list of well-known password wordlists from reliable GitHub sources (SecLists, and the
naive-hashcat release that hosts the full rockyou.txt). Sizes are the real byte sizes at the time
of curation; the live download reports exact bytes for the progress bar.

Security: the download API keys off an entry ``id`` here, never a client-supplied URL — the server
only ever fetches from this pinned allowlist, so there's no SSRF surface.
"""
from __future__ import annotations

_SECLISTS = "https://github.com/danielmiessler/SecLists"
_SECLISTS_RAW = "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords"
_NAIVE = "https://github.com/brannondorsey/naive-hashcat"

CATALOG: list[dict] = [
    {
        "id": "worst-500",
        "name": "500 worst passwords",
        "filename": "500-worst-passwords.txt",
        "description": "The classic 500-worst list. Tiny; an instant sanity check for the most obvious creds.",
        "repo": "danielmiessler/SecLists",
        "repo_url": _SECLISTS,
        "url": f"{_SECLISTS_RAW}/Common-Credentials/500-worst-passwords.txt",
        "size": 3491,
    },
    {
        "id": "xato-top-10k",
        "name": "xato-net — top 10,000",
        "filename": "xato-net-10-million-passwords-10000.txt",
        "description": "The 10k most common passwords. Tiny; a fast first pass that catches the weakest creds instantly.",
        "repo": "danielmiessler/SecLists",
        "repo_url": _SECLISTS,
        "url": f"{_SECLISTS_RAW}/Common-Credentials/xato-net-10-million-passwords-10000.txt",
        "size": 76497,
    },
    {
        "id": "darkweb2017-top10k",
        "name": "DarkWeb 2017 — top 10,000",
        "filename": "darkweb2017_top-10000.txt",
        "description": "10k most common passwords found in dark-web dumps (2017). A staple quick list.",
        "repo": "danielmiessler/SecLists",
        "repo_url": _SECLISTS,
        "url": f"{_SECLISTS_RAW}/Common-Credentials/darkweb2017_top-10000.txt",
        "size": 82603,
    },
    {
        "id": "probable-top12k",
        "name": "Probable-Wordlists — top 12,000",
        "filename": "probable-v2_top-12000.txt",
        "description": "The Probable-Wordlists project's top 12k — real-world passwords ranked by likelihood.",
        "repo": "danielmiessler/SecLists",
        "repo_url": _SECLISTS,
        "url": f"{_SECLISTS_RAW}/Common-Credentials/probable-v2_top-12000.txt",
        "size": 100206,
    },
    {
        "id": "rockyou-75",
        "name": "rockyou-75 (curated)",
        "filename": "rockyou-75.txt",
        "description": "SecLists' cleaned rockyou subset (printable, deduped). A small, high-signal rockyou.",
        "repo": "danielmiessler/SecLists",
        "repo_url": _SECLISTS,
        "url": f"{_SECLISTS_RAW}/Leaked-Databases/rockyou-75.txt",
        "size": 478936,
    },
    {
        "id": "xato-top-100k",
        "name": "xato-net — top 100,000",
        "filename": "xato-net-10-million-passwords-100000.txt",
        "description": "Top 100k common passwords. Good coverage-to-size ratio for a quick wordlist run.",
        "repo": "danielmiessler/SecLists",
        "repo_url": _SECLISTS,
        "url": f"{_SECLISTS_RAW}/Common-Credentials/xato-net-10-million-passwords-100000.txt",
        "size": 781879,
    },
    {
        "id": "ncsc-top-100k",
        "name": "NCSC — top 100,000",
        "filename": "100k-most-used-passwords-NCSC.txt",
        "description": "The UK NCSC's 100k most-breached passwords (from Have I Been Pwned analysis).",
        "repo": "danielmiessler/SecLists",
        "repo_url": _SECLISTS,
        "url": f"{_SECLISTS_RAW}/Common-Credentials/100k-most-used-passwords-NCSC.txt",
        "size": 835538,
    },
    {
        "id": "xato-top-1m",
        "name": "xato-net — top 1,000,000",
        "filename": "xato-net-10-million-passwords-1000000.txt",
        "description": "The popular 'top 1M'. A solid default wordlist for most engagements.",
        "repo": "danielmiessler/SecLists",
        "repo_url": _SECLISTS,
        "url": f"{_SECLISTS_RAW}/Common-Credentials/xato-net-10-million-passwords-1000000.txt",
        "size": 8557632,
    },
    {
        "id": "xato-full-10m",
        "name": "xato-net — full 10 million",
        "filename": "xato-net-10-million-passwords.txt",
        "description": "The complete xato-net 10-million list. Broad coverage without rockyou's size.",
        "repo": "danielmiessler/SecLists",
        "repo_url": _SECLISTS,
        "url": f"{_SECLISTS_RAW}/Common-Credentials/xato-net-10-million-passwords.txt",
        "size": 48312893,
    },
    {
        "id": "rockyou-full",
        "name": "rockyou.txt (full, 14M)",
        "filename": "rockyou.txt",
        "description": "The legendary rockyou breach list — ~14.3M passwords. The classic wordlist-attack baseline.",
        "repo": "brannondorsey/naive-hashcat",
        "repo_url": _NAIVE,
        "url": f"{_NAIVE}/releases/download/data/rockyou.txt",
        "size": 139921497,
    },
]

CATALOG_BY_ID = {entry["id"]: entry for entry in CATALOG}
