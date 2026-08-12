# HashForge

A local, resource-aware **hash identification & password-cracking orchestrator** for authorized
security engagements. Paste or drop dumped hashes → HashForge identifies the type(s), profiles the
machine, plans a hardware-tuned attack, cracks with live progress, and produces a client-ready
report. **All processing is local — hashes never leave the box.**

Standalone Django app, no framework on the frontend, no build step.

> ⛔ **Authorized use only.** HashForge is for hashes obtained during an authorized engagement with
> a signed statement of work and rules of engagement. Recovered plaintext is sensitive client data.

## Status

Build-order steps (per the spec §7). This is an incremental build:

| Step | What | State |
|------|------|-------|
| 1 | hashcat wrapper — device enumeration + benchmark parse (`forge/engine.py`) | **done** (verified live against a real GPU) |
| — | hashcat auto-detect + in-app install guidance (`forge/install_help.py`) | **done** |
| 2 | identification classifier — ranked candidates + `-m` mapping (`forge/identify.py`) | **done** |
| 3 | tab UI — input + identify (`templates/`, `static/`) | **done** |
| 4 | machine profiling — CPU/RAM/GPU/wordlists (`forge/hardware.py`) | **done** |
| — | downloadable wordlist catalog with live progress (`forge/wordlist_catalog.py`, `downloads.py`) | **done** |
| 5 | strategy planner — benchmark × keyspace → ETAs (`forge/planner.py`) | **done** |
| 6 | live crack — hashcat subprocess + progress + potfile (`forge/cracker.py`) | **done** (background thread + poll, not WebSocket; verified cracking sample MD5s on the GPU) |
| 7 | results table + strength rating | **done** |
| 8 | client PDF report — xhtml2pdf (`forge/report.py`) | **done** |

## Running it

```
python -m venv .venv
# Windows:  .venv\Scripts\Activate.ps1
# macOS/Linux:  source .venv/bin/activate
pip install -r requirements.txt
python manage.py migrate
python manage.py runserver 127.0.0.1:8000
```

Open **http://127.0.0.1:8000** → paste hashes (or **load sample dump**) → **identify hashes**. The
right rail shows the live machine profile and any wordlists on disk.

### The cracking engine

The identify + profile features work with **no external tools**. Actual cracking (steps 5–8) needs
the **hashcat** binary on `PATH`. HashForge **detects it automatically** — the header shows its
status, and when it's missing an in-app panel gives the exact per-OS install commands (with copy
buttons and a re-check button). Detection is an *active* check (`hashcat --version` actually runs),
not just a PATH lookup.

> hashcat resolves its OpenCL kernels relative to the current working directory, so HashForge
> always invokes it with `cwd` set to hashcat's own install folder — otherwise it fails with
> `./OpenCL/: No such file or directory`.

### Wordlists

Two ways to get lists into `data/wordlists/`:

- **In-app catalog** — the right rail lists famous wordlists (rockyou, xato-net top-N, NCSC,
  SecLists) from trusted GitHub sources with their size and repo link. Click **load** to download
  with a live progress bar. The server only ever fetches from that pinned allowlist (a catalog
  `id`, never a client-supplied URL — no SSRF surface).
- **Manually** — drop files into `data/wordlists/`, or point `HASHFORGE_WORDLIST_DIRS` (an
  `os.pathsep`-separated list of directories) at your existing collection.

Either way they're scanned for the profile display and gitignored — never committed.

## Layout

```
manage.py
config/            Django project (settings, urls, wsgi/asgi)
forge/
  identify.py      hash identification classifier — ranked candidates + hashcat -m modes
  engine.py        hashcat subprocess wrapper — device enum, benchmark parse (fixture-tested)
  hardware.py      machine profiler — psutil CPU/RAM + hashcat GPUs + wordlist scan
  views.py         JSON API: /api/identify/, /api/profile/
  templates/, static/   Ops Line UI (dark, JetBrains Mono + Inter, amber accent)
tests/             33 tests — classifier, engine parsers, profiler
data/              SQLite db + wordlists/ (gitignored)
```

## Testing

```
python manage.py test tests
```

## Security notes

- **Loopback only.** `ALLOWED_HOSTS` is `127.0.0.1`/`localhost`; do not expose this to a network.
  It processes recovered credential material.
- **No auth yet.** This is a single-operator local tool for now. Engagement-scoping, an append-only
  audit log, and Fernet-encrypted potfiles/recovered-plaintext at rest are planned alongside the
  cracking engine (they only become load-bearing once real secrets are stored).
- **Set `HASHFORGE_SECRET_KEY`** for anything beyond a throwaway local run.

## Design deviations from the source spec

The spec describes HashForge as a *tab inside the Red Team Platform*, reusing that platform's
engagement/audit/Fernet backbone. This is built instead as a **standalone project** (per direction),
so that shared backbone doesn't exist here yet — the audit log, engagement model, and encrypted
secrets store are re-created locally when the cracking/storage steps land, rather than imported.
