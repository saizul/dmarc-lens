"""Text, JSON, CSV and self-contained HTML output."""

from __future__ import annotations

import csv
import io
import json
from html import escape

from . import __version__
from .analyze import ALIGNED, CLASSES, FORWARDING, MISCONFIGURED, SUSPICIOUS, Analysis

CLASS_HELP = {
    ALIGNED: "authorised and passing DMARC",
    MISCONFIGURED: "a known service sending for you that fails alignment",
    FORWARDING: "forwarded or mailing-list copies of your own mail",
    SUSPICIOUS: "unknown source failing DMARC (possible spoofing)",
}

CSV_FIELDS = [
    "policy_domain",
    "header_from",
    "reporter",
    "report_id",
    "begin",
    "end",
    "source_ip",
    "rdns",
    "service",
    "count",
    "disposition",
    "reporter_dkim",
    "reporter_spf",
    "dkim_domains",
    "spf_domains",
    "envelope_from",
    "spf_aligned",
    "dkim_aligned",
    "dmarc_pass",
    "classification",
    "fixes",
]


def to_json(a: Analysis) -> str:
    return json.dumps(a.as_dict(), indent=2, sort_keys=False) + "\n"


def _csv_safe(value: object) -> object:
    # Neutralise spreadsheet formula injection from attacker-controlled report fields.
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def to_csv(a: Analysis) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=CSV_FIELDS, lineterminator="\n")
    w.writeheader()
    for row in a.rows:
        w.writerow({k: _csv_safe(v) for k, v in row.as_dict().items()})
    return buf.getvalue()


def to_text(a: Analysis, top: int = 10) -> str:
    out: list[str] = []
    if not a.domains:
        return "No DMARC aggregate reports found.\n"
    for d in a.domains:
        pol = f"p={d.policy_p}"
        if d.policy_sp:
            pol += f" sp={d.policy_sp}"
        if d.policy_pct != 100:
            pol += f" pct={d.policy_pct}"
        pol += f" adkim={d.adkim} aspf={d.aspf}"
        span = f"{d.as_dict()['begin']} to {d.as_dict()['end']}"
        out.append(f"== {d.domain}  ({pol})")
        out.append(
            f"   {d.total:,} messages, {d.reports} reports from {len(d.reporters)} reporters, "
            f"{span}"
        )
        out.append(
            f"   DMARC pass {d.pct(d.dmarc_pass):.1f}%   SPF aligned {d.pct(d.spf_aligned):.1f}%"
            f"   DKIM aligned {d.pct(d.dkim_aligned):.1f}%"
        )
        out.append("")
        for c in CLASSES:
            n = d.by_class[c]
            out.append(f"   {c:<20} {n:>9,}  {d.pct(n):5.1f}%  {CLASS_HELP[c]}")
        out.append("")
        if d.verdict:
            out.append(f"   Verdict: {d.verdict.status.upper()}. {d.verdict.message}")
            out.append("")
        if d.fixes:
            out.append("   Fixes:")
            for svc, fixes in d.fixes.items():
                for f in fixes:
                    out.append(f"   - {svc}: {f}")
            out.append("")
        shown = [s for s in d.sources if s.classification != ALIGNED][:top]
        if shown:
            out.append("   Sources needing attention:")
            out.append(f"   {'ip':<40} {'messages':>9}  {'class':<20} service / rdns")
            for s in shown:
                label = s.service or s.rdns or "-"
                out.append(f"   {s.ip:<40} {s.count:>9,}  {s.classification:<20} {label}")
            out.append("")
        good = [s for s in d.sources if s.classification == ALIGNED]
        if good:
            by_svc: dict[str, int] = {}
            for s in good:
                name = s.service or "own / unrecognised servers"
                by_svc[name] = by_svc.get(name, 0) + s.count
            out.append("   Authorised senders:")
            for name, n in sorted(by_svc.items(), key=lambda kv: -kv[1]):
                out.append(f"   - {name}: {n:,}")
            out.append("")
    if a.duplicates:
        out.append(f"({a.duplicates} duplicate reports skipped)")
    return "\n".join(out).rstrip() + "\n"


_COLORS = {
    ALIGNED: "#2e7d32",
    MISCONFIGURED: "#ef6c00",
    FORWARDING: "#1565c0",
    SUSPICIOUS: "#c62828",
}


def _bar(values: list[tuple[str, int, str]], width: int = 560) -> str:
    """Horizontal bar chart as inline SVG; labels are escaped."""
    if not values:
        return ""
    peak = max(v for _, v, _ in values) or 1
    h = 26
    label_w = 200
    parts = [
        f'<svg role="img" width="{width}" height="{h * len(values) + 4}" '
        f'viewBox="0 0 {width} {h * len(values) + 4}" xmlns="http://www.w3.org/2000/svg">'
    ]
    for i, (label, v, color) in enumerate(values):
        y = i * h + 2
        bw = max(1, int((width - label_w - 90) * v / peak)) if v else 0
        parts.append(
            f'<text x="0" y="{y + 17}" font-size="13" fill="currentColor">'
            f"{escape(label[:30])}</text>"
            f'<rect x="{label_w}" y="{y + 4}" width="{bw}" height="16" rx="3" fill="{color}">'
            f"<title>{escape(label)}: {v:,}</title></rect>"
            f'<text x="{label_w + bw + 6}" y="{y + 17}" font-size="12" fill="currentColor">'
            f"{v:,}</text>"
        )
    parts.append("</svg>")
    return "".join(parts)


_CSS = """
body{font:15px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:0;background:#f6f7f9;
color:#1d2433}
main{max-width:1080px;margin:0 auto;padding:24px}
h1{font-size:24px;margin:0 0 4px}h2{font-size:20px;margin:0}
section{background:#fff;border:1px solid #e3e6eb;border-radius:10px;padding:20px;margin:18px 0}
.kpis{display:flex;flex-wrap:wrap;gap:12px;margin:14px 0}
.kpi{border:1px solid #e3e6eb;border-radius:8px;padding:10px 14px;min-width:120px}
.kpi b{display:block;font-size:22px}.muted{color:#5b6475;font-size:13px}
.verdict{padding:12px 14px;border-radius:8px;margin:12px 0;font-weight:500}
.ready{background:#e8f5e9}.not-ready{background:#ffebee}.need-more-data,.no-data{background:#fff8e1}
.at-reject{background:#e3f2fd}
table{border-collapse:collapse;width:100%;font-size:13px}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #eef0f3;vertical-align:top}
th{background:#fafbfc}td.n{text-align:right;font-variant-numeric:tabular-nums}
.tag{display:inline-block;padding:1px 8px;border-radius:10px;color:#fff;font-size:12px}
ul.fix li{margin:4px 0}code{background:#f1f3f5;padding:1px 4px;border-radius:4px}
@media (prefers-color-scheme:dark){body{background:#12151b;color:#e6e9ef}
section,.kpi{background:#1a1f27;border-color:#2b3240}th{background:#202633}
td,th{border-color:#2b3240}.muted{color:#9aa3b2}code{background:#262d3a}
.ready{background:#1d3321}.not-ready{background:#3a1f22}.need-more-data,.no-data{background:#3a3220}
.at-reject{background:#1b2a3d}}
"""


def to_html(a: Analysis, top: int = 50) -> str:
    e = escape
    body: list[str] = [
        "<h1>DMARC report</h1>",
        f'<p class="muted">Generated by dmarc-lens {e(__version__)}. '
        f"{len(a.domains)} domain(s), {len(a.rows)} records"
        + (f", {a.duplicates} duplicate reports skipped" if a.duplicates else "")
        + ".</p>",
    ]
    if not a.domains:
        body.append("<section><p>No DMARC aggregate reports found.</p></section>")
    for d in a.domains:
        info = d.as_dict()
        pol = f"p={d.policy_p}" + (f" sp={d.policy_sp}" if d.policy_sp else "")
        pol += f" pct={d.policy_pct} adkim={d.adkim} aspf={d.aspf}"
        body.append("<section>")
        body.append(f"<h2>{e(d.domain)}</h2>")
        body.append(
            f'<p class="muted">{e(pol)} &middot; {e(info["begin"])} to {e(info["end"])} '
            f"&middot; {d.reports} reports from {e(', '.join(sorted(d.reporters)))}</p>"
        )
        body.append('<div class="kpis">')
        for label, val in (
            ("messages", f"{d.total:,}"),
            ("DMARC pass", f"{d.pct(d.dmarc_pass):.1f}%"),
            ("SPF aligned", f"{d.pct(d.spf_aligned):.1f}%"),
            ("DKIM aligned", f"{d.pct(d.dkim_aligned):.1f}%"),
            ("suspicious", f"{d.by_class[SUSPICIOUS]:,}"),
        ):
            body.append(
                f'<div class="kpi"><b>{e(val)}</b><span class="muted">{e(label)}</span></div>'
            )
        body.append("</div>")
        if d.verdict:
            v = d.verdict
            body.append(
                f'<div class="verdict {e(v.status)}">{e(v.status.upper())}: {e(v.message)}</div>'
            )
        body.append(_bar([(c, d.by_class[c], _COLORS[c]) for c in CLASSES]))
        svc_totals: dict[str, int] = {}
        for s in d.sources:
            name = s.service or "unrecognised"
            svc_totals[name] = svc_totals.get(name, 0) + s.count
        if svc_totals:
            body.append("<h3>Volume by sending service</h3>")
            body.append(
                _bar(
                    [
                        (k, v, "#546e7a")
                        for k, v in sorted(svc_totals.items(), key=lambda kv: -kv[1])[:12]
                    ]
                )
            )
        if d.fixes:
            body.append('<h3>What to fix</h3><ul class="fix">')
            for svc, fixes in d.fixes.items():
                for f in fixes:
                    body.append(f"<li><b>{e(svc)}</b>: {e(f)}</li>")
            body.append("</ul>")
        body.append("<h3>Sources</h3><table><thead><tr><th>IP</th><th>Service / rDNS</th>")
        body.append(
            '<th>Class</th><th class="n">Messages</th><th class="n">DMARC pass</th>'
            "<th>Header From</th></tr></thead><tbody>"
        )
        for s in d.sources[:top]:
            color = _COLORS[s.classification]
            body.append(
                f"<tr><td><code>{e(s.ip)}</code></td><td>{e(s.service or s.rdns or '-')}</td>"
                f'<td><span class="tag" style="background:{color}">{e(s.classification)}</span>'
                f'</td><td class="n">{s.count:,}</td><td class="n">{s.passing:,}</td>'
                f"<td>{e(', '.join(sorted(s.header_from)))}</td></tr>"
            )
        body.append("</tbody></table>")
        if len(d.sources) > top:
            body.append(f'<p class="muted">{len(d.sources) - top} more sources in the CSV.</p>')
        body.append("</section>")
    body.append(
        "<section><h3>How to read this</h3><ul>"
        + "".join(f"<li><b>{e(c)}</b>: {e(CLASS_HELP[c])}.</li>" for c in CLASSES)
        + "</ul></section>"
    )
    return (
        '<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
        "style-src 'unsafe-inline'; img-src data:\">"
        f"<title>DMARC report</title><style>{_CSS}</style></head><body><main>"
        + "\n".join(body)
        + "</main></body></html>\n"
    )
