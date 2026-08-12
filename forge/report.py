"""Client-ready PDF report — HashForge §4.6/§6.

Renders the crack results into a presentation PDF via xhtml2pdf: a summary (recovered X/Y, % weak),
the strategy used, and a per-account findings table (hash · type · plaintext · strength). Recovered
plaintext is sensitive client data — this runs locally and the PDF is streamed straight back, never
written to disk here.
"""
from __future__ import annotations

import csv
import html
import io
from datetime import datetime, timezone

from xhtml2pdf import pisa

_STRENGTH_COLOR = {"weak": "#c0341d", "medium": "#b5710a", "strong": "#1f7a3d", "uncracked": "#555"}

_CSS = """
@page { size: A4; margin: 1.6cm 1.5cm; }
body { font-family: Helvetica, sans-serif; font-size: 10pt; color: #1a1a1a; }
h1 { font-size: 19pt; color: #0b0e0c; margin: 0 0 2pt; }
.sub { color: #666; font-size: 9pt; margin-bottom: 16pt; }
.tiles { width: 100%; margin-bottom: 16pt; }
.tiles td { border: 1pt solid #ddd; padding: 9pt 11pt; width: 25%; }
.tile-n { font-size: 17pt; font-weight: bold; color: #0b0e0c; }
.tile-l { font-size: 7.5pt; letter-spacing: 1pt; color: #777; text-transform: uppercase; }
h2 { font-size: 12pt; color: #0b0e0c; border-bottom: 1.5pt solid #d99a1c; padding-bottom: 3pt; margin: 16pt 0 8pt; }
table.data { width: 100%; border-collapse: collapse; font-size: 8.5pt; }
table.data th { text-align: left; background: #f0f0ef; padding: 5pt 7pt; font-size: 7.5pt; text-transform: uppercase; letter-spacing: .5pt; color: #444; }
table.data td { padding: 5pt 7pt; border-bottom: 0.5pt solid #e5e5e5; vertical-align: top; }
.mono { font-family: Courier, monospace; }
.pill { font-family: Courier, monospace; font-size: 7.5pt; padding: 1pt 6pt; color: #fff; }
.note { color: #666; font-size: 8.5pt; margin-top: 14pt; border-top: 0.5pt solid #ddd; padding-top: 8pt; }
"""


def _esc(s) -> str:
    return html.escape(str(s if s is not None else ""))


def build_csv(findings: list[dict]) -> str:
    """The findings as CSV (username, hash, type, plaintext, strength) for import into a
    spreadsheet or another tool. Same data as the PDF, minus the presentation."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["username", "hash", "type", "plaintext", "strength"])
    for f in findings:
        cracked = f.get("plain") is not None
        writer.writerow([
            f.get("username", ""),
            f.get("hash", ""),
            f.get("type", ""),
            f.get("plain") if cracked else "",
            f.get("strength") or ("cracked" if cracked else "uncracked"),
        ])
    return buf.getvalue()


def _fmt_duration(secs) -> str:
    secs = secs or 0
    if secs < 1:
        return "<1s"
    if secs < 60:
        return f"{secs:.1f}s"
    minutes, seconds = divmod(int(secs), 60)
    if minutes < 60:
        return f"{minutes}m {seconds}s"
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h {minutes}m"


def build_report(title: str, strategy: str, findings: list[dict], elapsed_seconds: float | None = None) -> io.BytesIO:
    """findings: [{hash, type, username, plain, strength}] — cracked and uncracked. Returns a
    BytesIO of the rendered PDF."""
    total = len(findings)
    cracked = [f for f in findings if f.get("strength") != "uncracked" and f.get("plain") is not None]
    weak = [f for f in findings if f.get("strength") == "weak"]
    pct_rec = round(len(cracked) / total * 100) if total else 0
    pct_weak = round(len(weak) / total * 100) if total else 0
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    took = f" · crack took {_fmt_duration(elapsed_seconds)}" if elapsed_seconds else ""

    rows = []
    for f in findings:
        strength = f.get("strength") or "uncracked"
        color = _STRENGTH_COLOR.get(strength, "#555")
        plain = f.get("plain")
        plain_disp = "(empty password)" if plain == "" else (_esc(plain) if plain is not None else "—")
        rows.append(
            "<tr>"
            f"<td class='mono'>{_esc((f.get('hash') or '')[:36])}</td>"
            f"<td>{_esc(f.get('username') or '—')}</td>"
            f"<td>{_esc(f.get('type') or '—')}</td>"
            f"<td class='mono'>{plain_disp}</td>"
            f"<td><span class='pill' style='background:{color}'>{_esc(strength)}</span></td>"
            "</tr>"
        )

    doc = f"""<html><head><style>{_CSS}</style></head><body>
      <h1>{_esc(title or 'Password Assessment')}</h1>
      <div class="sub">HashForge · generated {generated}{took} · all processing local</div>
      <table class="tiles"><tr>
        <td><div class="tile-n">{total}</div><div class="tile-l">Hashes</div></td>
        <td><div class="tile-n">{len(cracked)}</div><div class="tile-l">Recovered · {pct_rec}%</div></td>
        <td><div class="tile-n">{len(weak)}</div><div class="tile-l">Weak · {pct_weak}%</div></td>
        <td><div class="tile-n">{_esc(strategy or '—')}</div><div class="tile-l">Strategy</div></td>
      </tr></table>
      <h2>Findings</h2>
      <table class="data">
        <thead><tr><th>Hash</th><th>Account</th><th>Type</th><th>Plaintext</th><th>Strength</th></tr></thead>
        <tbody>{''.join(rows)}</tbody>
      </table>
      <div class="note">Weak = recovered from a wordlist alone; medium = required rule/hybrid mutations;
      strong = brute force only, or uncracked within scope. Recovered credentials are sensitive client
      data — handle and store per the engagement's rules.</div>
    </body></html>"""

    buf = io.BytesIO()
    result = pisa.CreatePDF(doc, dest=buf)
    if result.err:
        raise RuntimeError("PDF generation failed")
    buf.seek(0)
    return buf
