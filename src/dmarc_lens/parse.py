"""Parse DMARC aggregate reports (RFC 7489 appendix C and the DMARCbis schema).

The parser is deliberately forgiving about reporter quirks (namespaces, upper
case values, stray whitespace, missing optional elements) and deliberately
strict about XML safety: documents with a DOCTYPE or ENTITY declaration are
refused before they reach the XML parser, so entity expansion and external
entity tricks cannot work.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timezone

_UNSAFE = re.compile(rb"<!\s*(DOCTYPE|ENTITY)", re.IGNORECASE)


class ReportError(Exception):
    """The document is not a usable DMARC aggregate report."""


class UnsafeXMLError(ReportError):
    """The document contains a DOCTYPE or ENTITY declaration."""


@dataclass
class Policy:
    domain: str
    adkim: str = "r"
    aspf: str = "r"
    p: str = "none"
    sp: str = ""
    np: str = ""
    pct: int = 100
    testing: str = ""


@dataclass
class AuthResult:
    domain: str
    result: str
    selector: str = ""
    scope: str = ""


@dataclass
class Record:
    source_ip: str
    count: int
    disposition: str
    eval_dkim: str
    eval_spf: str
    header_from: str
    envelope_from: str = ""
    envelope_to: str = ""
    reasons: list[str] = field(default_factory=list)
    dkim: list[AuthResult] = field(default_factory=list)
    spf: list[AuthResult] = field(default_factory=list)


@dataclass
class Report:
    org_name: str
    email: str
    report_id: str
    begin: int
    end: int
    policy: Policy
    records: list[Record] = field(default_factory=list)
    source: str = ""

    @property
    def key(self) -> tuple[str, str]:
        return (self.org_name.lower(), self.report_id)

    @property
    def begin_iso(self) -> str:
        return _iso(self.begin)

    @property
    def end_iso(self) -> str:
        return _iso(self.end)


def _iso(ts: int) -> str:
    if not ts:
        return ""
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d")


def _strip_ns(root: ET.Element) -> None:
    for el in root.iter():
        if isinstance(el.tag, str) and "}" in el.tag:
            el.tag = el.tag.split("}", 1)[1]
        el.tag = el.tag.lower() if isinstance(el.tag, str) else el.tag


def _text(el: ET.Element | None, path: str, default: str = "") -> str:
    if el is None:
        return default
    found = el.find(path)
    if found is None or found.text is None:
        return default
    return found.text.strip()


def _int(value: str, default: int = 0) -> int:
    try:
        return int(value.strip())
    except (ValueError, AttributeError):
        try:
            return int(float(value))
        except (ValueError, TypeError):
            return default


def _domain(value: str) -> str:
    return value.strip().strip(".").lower()


def _norm(value: str) -> str:
    return value.strip().lower()


def safe_fromstring(data: bytes) -> ET.Element:
    """Parse XML bytes after refusing DOCTYPE and ENTITY declarations."""
    if _UNSAFE.search(data):
        raise UnsafeXMLError("XML contains a DOCTYPE or ENTITY declaration; refused")
    try:
        return ET.fromstring(data)
    except ET.ParseError as exc:
        raise ReportError(f"invalid XML: {exc}") from exc


def parse_report(data: bytes, source: str = "") -> Report:
    root = safe_fromstring(data)
    _strip_ns(root)
    if root.tag != "feedback":
        raise ReportError(f"root element is <{root.tag}>, expected <feedback>")

    meta = root.find("report_metadata")
    if meta is None:
        raise ReportError("missing <report_metadata>")
    report_id = _text(meta, "report_id")
    if not report_id:
        raise ReportError("missing <report_id>")

    pp = root.find("policy_published")
    domain = _domain(_text(pp, "domain"))
    if not domain:
        raise ReportError("missing <policy_published><domain>")
    pct_raw = _text(pp, "pct")
    policy = Policy(
        domain=domain,
        adkim=(_norm(_text(pp, "adkim", "r")) or "r")[:1],
        aspf=(_norm(_text(pp, "aspf", "r")) or "r")[:1],
        p=_norm(_text(pp, "p", "none")) or "none",
        sp=_norm(_text(pp, "sp")),
        np=_norm(_text(pp, "np")),
        pct=_int(pct_raw, 100) if pct_raw else 100,
        testing=_norm(_text(pp, "testing")),
    )

    report = Report(
        org_name=_text(meta, "org_name") or "unknown reporter",
        email=_text(meta, "email"),
        report_id=report_id,
        begin=_int(_text(meta, "date_range/begin")),
        end=_int(_text(meta, "date_range/end")),
        policy=policy,
        source=source,
    )

    for rec in root.findall("record"):
        row = rec.find("row")
        ids = rec.find("identifiers")
        pe = row.find("policy_evaluated") if row is not None else None
        header_from = _domain(_text(ids, "header_from")) or domain
        r = Record(
            source_ip=_text(row, "source_ip"),
            count=max(_int(_text(row, "count", "1"), 1), 0),
            disposition=_norm(_text(pe, "disposition", "none")) or "none",
            eval_dkim=_norm(_text(pe, "dkim")),
            eval_spf=_norm(_text(pe, "spf")),
            header_from=header_from,
            envelope_from=_domain(_text(ids, "envelope_from")),
            envelope_to=_domain(_text(ids, "envelope_to")),
        )
        if pe is not None:
            for reason in pe.findall("reason"):
                rtype = _norm(_text(reason, "type"))
                if rtype:
                    r.reasons.append(rtype)
        auth = rec.find("auth_results")
        if auth is not None:
            for d in auth.findall("dkim"):
                r.dkim.append(
                    AuthResult(
                        domain=_domain(_text(d, "domain")),
                        result=_norm(_text(d, "result", "none")),
                        selector=_text(d, "selector"),
                    )
                )
            for s in auth.findall("spf"):
                r.spf.append(
                    AuthResult(
                        domain=_domain(_text(s, "domain")),
                        result=_norm(_text(s, "result", "none")),
                        scope=_norm(_text(s, "scope", "mfrom")),
                    )
                )
        if not r.source_ip:
            continue
        report.records.append(r)
    return report
