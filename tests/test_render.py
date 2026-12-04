from __future__ import annotations

import csv
import io
import json

from conftest import FIXTURES, minimal, record

from dmarc_lens import load
from dmarc_lens.analyze import analyze
from dmarc_lens.parse import parse_report
from dmarc_lens.render import to_csv, to_html, to_json, to_text


def _analysis():  # type: ignore[no-untyped-def]
    reports, _ = load([str(FIXTURES)])
    return analyze(reports)


def test_text_summary() -> None:
    out = to_text(_analysis())
    assert "== example.com  (p=none sp=none adkim=r aspf=r)" in out
    assert "Verdict: NOT-READY" in out
    assert "185.220.101.7" in out
    assert "Google Workspace / Gmail: 930" in out
    assert "(1 duplicate reports skipped)" in out


def test_json_is_valid_and_complete() -> None:
    data = json.loads(to_json(_analysis()))
    assert data["duplicates_skipped"] == 1
    ex = data["domains"][0]
    assert ex["messages"] == 1315
    assert ex["verdict"]["status"] == "not-ready"
    assert ex["classification"]["suspicious"] == 32
    assert ex["sources"][0]["classification"] == "suspicious"


def test_csv_rows_and_formula_injection() -> None:
    rows = list(csv.DictReader(io.StringIO(to_csv(_analysis()))))
    assert len(rows) == 5 + 3 + 2  # google (duplicate skipped) + microsoft + yahoo
    assert {r["classification"] for r in rows} >= {"suspicious", "legit-aligned"}

    evil = parse_report(minimal(record("192.0.2.1"), org="=HYPERLINK(&quot;x&quot;)"))
    out = to_csv(analyze([evil]))
    assert "'=HYPERLINK" in out


def test_html_is_self_contained_and_escaped() -> None:
    evil = parse_report(
        minimal(
            record("192.0.2.1", header_from="&lt;script&gt;alert(1)&lt;/script&gt;.example"),
            org="&lt;img src=x onerror=alert(1)&gt;",
        )
    )
    html = to_html(analyze([evil]))
    assert "<script" not in html
    assert "<img" not in html
    assert "&lt;script&gt;" in html
    assert "http://" not in html.replace('xmlns="http://www.w3.org/2000/svg"', "")
    assert "https://" not in html
    assert "<svg" in html


def test_html_full_report() -> None:
    html = to_html(_analysis())
    assert html.startswith("<!DOCTYPE html>")
    assert "NOT-READY" in html and "SendGrid" in html and "What to fix" in html


def test_empty() -> None:
    from dmarc_lens.analyze import Analysis

    assert "No DMARC" in to_text(Analysis([], []))
    assert "No DMARC" in to_html(Analysis([], []))
