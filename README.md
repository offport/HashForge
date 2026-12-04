# HashForge

<p align="center">
  <img src="forge/static/forge/img/brand/hashforge-icon.svg" alt="HashForge" width="112"><br>
  <em>identify · crack · report</em>
</p>

![HashForge dashboard](screenshots/dashboard.png)

A local, resource-aware **hash identification & password-cracking orchestrator** for authorized
security engagements. Paste or drop dumped password hashes and HashForge walks you from
*"I have a pile of hashes"* to *"here's what cracked, how fast, and how weak the passwords were"* —
identify → profile the machine → benchmark → plan a hardware-tuned attack → crack with live
progress → export a client-ready report.

**Everything runs locally. Hashes and recovered plaintext never leave the machine.**

Standalone Django app. No frontend framework, no build step.

> ⛔ **Authorized use only.** HashForge is for hashes obtained during an authorized engagement with
> a signed statement of work and rules of engagement. Recovered plaintext is sensitive client data.
> See [Risks & responsible use](#risks--responsible-use).

---

## What it does

1. **Identify** — parses a mixed dump (raw hashes, `user:hash`, pwdump/secretsdump NTLM lines,
   `$…$` crypt strings) and returns **ranked** candidate types per hash, each with its hashcat `-m`
   mode. It never collapses an ambiguous shape to one answer — a bare 32-hex hash is MD5 *or* NTLM
   *or* MD4…, ranked for you to confirm.
2. **Profile** — reads the actual compute on this box: CPU/RAM (psutil), GPU(s) (hashcat's device
   list), and the wordlists on disk.
3. **Benchmark** — runs hashcat's own benchmark for the relevant hash types, so ETAs come from
   *measured* hardware speed, not guesses.
4. **Plan** — proposes attack strategies (wordlist + rules, hybrid mask, brute force), each with a
   real ETA derived from your GPU's benchmark × the keyspace. Hash-type-aware: for slow hashes like
   bcrypt it steers you to wordlist/rules and marks brute force infeasible.
5. **Crack** — launches hashcat, streams live progress (percent, speed, recovered count), and shows
   recovered plaintext with a strength rating and how long it took.
6. **Report** — exports a client-ready PDF: recovery summary, strategy, per-account findings table.

---

## Screenshots

**Identify** — paste a mixed dump and get ranked candidate types per hash, each with its hashcat `-m` mode:

![Hash identification](screenshots/identify.png)

**Plan** — attack strategies with ETAs derived from a live hashcat benchmark of *your* GPU:

![Hardware-tuned attack plan](screenshots/plan.png)

**Download wordlists** — famous lists from trusted GitHub sources, fetched straight into `data/wordlists/`:

![Wordlist download catalog](screenshots/wordlists.png)

**User management & first-run login** — no roles; the one-time bootstrap credential shows until you create an account:

![User management](screenshots/users.png)

![First-run login](screenshots/login.png)

---

## Install

Requires **Python 3.11+**.

```
git clone <your-repo-url> hashforge
cd hashforge
python -m venv .venv
# Windows:  .venv\Scripts\Activate.ps1
# macOS/Linux:  source .venv/bin/activate
pip install -r requirements.txt
python manage.py migrate
python manage.py runserver 127.0.0.1:8000
```

Open **http://127.0.0.1:8000**.

Identification and machine profiling work with **no external tools**. Actual cracking needs the
**hashcat** binary — see [About hashcat](#about-hashcat). HashForge detects it automatically and, if
it's missing, shows the exact per-OS install commands in the app (with copy buttons and a re-check).

### First login

The whole app is behind a login. On first run **no users exist**, so the login page shows a
one-time bootstrap credential as a hint:

```
user  admin
pass  hashforge
```

Sign in with it to create the first account. **Change or delete it immediately** — go to
**users** (top bar) and create your own account, then delete `admin` or reset its password.

Override the bootstrap default before first run with env vars:

```
HASHFORGE_BOOTSTRAP_USERNAME=you
HASHFORGE_BOOTSTRAP_PASSWORD=a-strong-password
```

Also set `HASHFORGE_SECRET_KEY` for anything beyond a throwaway local run.

---

## Using it

1. **Paste hashes** into the input (or **load sample dump** to try it), then **identify hashes**.
   The results table ranks candidate types per hash and flags things like the empty-password NT
   hash. Comment (`#`) and blank lines are ignored.
2. In the right rail, hit **run** under **Benchmark** to measure this machine's H/s for the
   identified hash types (needs hashcat). This is a one-time cost per type — results are cached.
3. In **Attack plan**, pick the **hash type to attack** (confirm the algorithm — identification can
   be ambiguous) and a **wordlist**, then **build plan**. You get three strategy cards with real,
   hardware-tuned ETAs. Slow hashes automatically steer away from brute force.
4. Pick a strategy and **Launch attack**. hashcat runs; you watch live progress, speed, and
   recovered count. Results show plaintext + a weak/medium/strong rating, and how long it took.
5. **Download PDF report** for a client-ready deliverable.

### User management

Reached from **users** in the top bar. **There are no roles — every signed-in user is equal** and
can create, delete, or reset the password of any account (including their own).

- **Create** — username + password (min 8 chars).
- **Reset password** — set a new password for any user.
- **Delete** — remove a user. Deleting *every* user re-enables the first-run bootstrap login, so
  you can never permanently lock yourself out — it's a recoverable escape hatch, not a lockout.

### Wordlists

Two ways to get lists into `data/wordlists/`:

- **In-app catalog** — the **Download wordlists** panel lists ~10 well-known industry wordlists
  (rockyou full/curated, xato-net top-N, NCSC, DarkWeb 2017, Probable-Wordlists, 500-worst) from
  trusted GitHub sources, with each one's size and repo link. Click **load** to download with a
  live progress bar. The server only ever fetches from that pinned allowlist (a catalog `id`,
  never a client-supplied URL — no SSRF surface).
- **Bring your own** — the **＋ upload** button on the *Wordlists on disk* panel, or drop files into
  `data/wordlists/` manually, or point `HASHFORGE_WORDLIST_DIRS` (an `os.pathsep`-separated list of
  directories) at your existing collection.

Either way they're scanned for the profile display and **gitignored** — never committed.

---

## About hashcat

[**hashcat**](https://hashcat.net/hashcat/) is the industry-standard, GPU-accelerated password
recovery tool — 300+ hash modes, extremely fast on a GPU. It's the cracking engine behind
HashForge; HashForge is the orchestration layer (identify, hardware-aware planning, live progress,
reporting) around it.

- **Install it** from your OS package manager or <https://hashcat.net>, or use HashForge's in-app
  install guidance (it shows the exact commands for your OS when hashcat isn't detected). On
  Windows it ships as a `.7z` you unpack and add to `PATH`.
- **It needs a GPU** (with an OpenCL/CUDA runtime) to be fast. It runs CPU-only too, just slowly.
- **Gotcha HashForge handles for you:** hashcat resolves its OpenCL kernels and `rules/` relative
  to the *current working directory*, not the binary — so HashForge always invokes it with `cwd`
  set to hashcat's own install folder. Without that it fails with `./OpenCL/: No such file`.
- **Results come from the potfile.** hashcat 6.x `--outfile-format` numbers are comma-combinable and
  shifted (`3` alone is `hex_plain`, not `hash:plain`), so HashForge reads cracked results from the
  job-scoped potfile (reliably `hash:plain`, with `$HEX[…]` decoding).
- **Modes** — every candidate HashForge identifies maps to a hashcat `-m` mode (0 = MD5, 1000 =
  NTLM, 3200 = bcrypt, 1800 = sha512crypt, 22000 = WPA, …). The "hash type to attack" selector is
  where you confirm which `-m` to run before cracking.

HashForge pins the **hashcat 6.2.6** release in its install guidance; newer versions generally work.

---

## Risks & responsible use

- **This is offensive tooling.** Cracking recovered credential material is only lawful against
  hashes you are explicitly authorized to test, under a signed statement of work and rules of
  engagement. Cracking hashes you don't have permission to is illegal in most jurisdictions.
- **Recovered plaintext is sensitive client data.** HashForge keeps crack scratch (hashes,
  potfiles) in `data/cracks/` and never transmits it anywhere. That directory is gitignored. Handle
  and store recovered credentials per the engagement's rules, and purge them when done.
- **Local-only by design.** `ALLOWED_HOSTS` is `127.0.0.1`/`localhost`. Do not expose this to a
  network — it runs a password cracker and holds recovered credentials. If you deliberately widen
  access (e.g. over Tailscale), understand you're changing the threat model.
- **The bootstrap login is a convenience, not real security.** The default `admin`/`hashforge`
  hint exists only until the first account is created. Change it immediately; set a real
  `HASHFORGE_BOOTSTRAP_PASSWORD` and `HASHFORGE_SECRET_KEY`.
- **Not yet built:** per-engagement scoping, an append-only audit log, and Fernet-encrypted
  potfiles/recovered-plaintext at rest. Until those land, treat the whole `data/` directory as
  sensitive.

---

## Layout

```
manage.py
config/                 Django project (settings, urls, wsgi/asgi)
forge/
  identify.py           hash identification classifier — ranked candidates + hashcat -m modes
  engine.py             hashcat wrapper — device enum, benchmark parse + cache (fixture-tested)
  hardware.py           machine profiler — psutil CPU/RAM + hashcat GPUs + wordlist scan
  install_help.py       hashcat auto-detect + per-OS install guidance
  planner.py            attack planner — keyspace × measured speed → hardware-tuned ETAs
  cracker.py            live crack runner — hashcat subprocess, progress, potfile, strength rating
  wordlist_catalog.py   curated catalog of downloadable industry wordlists
  downloads.py          background wordlist downloader with progress
  report.py             client-ready PDF (xhtml2pdf)
  accounts.py           login, logout, and user management (no roles)
  views.py              JSON API + page
  templates/, static/   Ops Line UI (dark, JetBrains Mono + Inter, amber accent)
    static/forge/img/brand/   logo — shattered-padlock mark (icon / horizontal / vertical / mono SVGs)
tests/                  ~99 tests — classifier, engine, planner, cracker, downloads, report, auth
data/                   SQLite db, wordlists/, cracks/ (all gitignored)
```

The brand mark is a **shattered padlock** — snapped shackle, fragments flying — in flat amber, the
lock HashForge breaks. `hashforge-icon.svg` doubles as the favicon and the in-app topbar mark; the
other three are the horizontal, vertical, and `currentColor` monochrome lockups. The keyhole is a
true cut-out (`fill-rule`), so the mark reads on light and dark backgrounds alike.

## Testing

```
python manage.py test tests
```

The hashcat-dependent parsers are tested against fixtures, so the suite passes with or without
hashcat installed.

## Design note

The original spec describes HashForge as a *tab inside a larger Red Team Platform*, reusing that
platform's engagement/audit/Fernet backbone. This is built instead as a **standalone project**, so
that shared backbone isn't inherited — the login/user layer here is HashForge's own, and the
engagement-scoping/audit/encrypted-secrets pieces are noted above as not-yet-built.
