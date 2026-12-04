"""Turn parsed reports into per-domain statistics, classified sources and a verdict."""

from __future__ import annotations

import ipaddress
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Callable

from .domains import aligned
from .parse import Record, Report
from .senders import Service, by_domain, by_ip, by_rdns, reverse_dns

ALIGNED = "legit-aligned"
MISCONFIGURED = "legit-misconfigured"
FORWARDING = "forwarding"
SUSPICIOUS = "suspicious"
CLASSES = (ALIGNED, MISCONFIGURED, FORWARDING, SUSPICIOUS)

FORWARD_REASONS = frozenset({"forwarded", "mailing_list", "trusted_forwarder"})
NEXT_POLICY = {"none": "quarantine", "quarantine": "reject"}


@dataclass
class CustomSender:
    """A sender the user declares as their own (``--sender NAME=CIDR``)."""

    name: str
    network: ipaddress.IPv4Network | ipaddress.IPv6Network

    @classmethod
    def parse(cls, spec: str) -> CustomSender:
        name, sep, cidr = spec.partition("=")
        if not sep or not name.strip():
            raise ValueError(f"expected NAME=CIDR, got {spec!r}")
        return cls(name.strip(), ipaddress.ip_network(cidr.strip(), strict=False))

    def as_service(self) -> Service:
        cidr = str(self.network)
        kind = "ip4" if self.network.version == 4 else "ip6"
        return Service(
            key="custom:" + self.name,
            name=self.name,
            networks=(cidr,),
            domain_hints=(),
            rdns_hints=(),
            spf_fix=f"Add {kind}:{cidr} to the domain's SPF record.",
            dkim_fix=f"Configure DKIM signing with d=<your domain> on {self.name}.",
        )


@dataclass
class Row:
    """One report record, evaluated."""

    report: Report
    record: Record
    spf_aligned: bool
    dkim_aligned: bool
    dmarc_pass: bool
    service: Service | None
    rdns: str
    classification: str
    fixes: list[str]

    @property
    def domain(self) -> str:
        return self.report.policy.domain

    def as_dict(self) -> dict[str, Any]:
        r = self.record
        return {
            "policy_domain": self.domain,
            "header_from": r.header_from,
            "reporter": self.report.org_name,
            "report_id": self.report.report_id,
            "begin": self.report.begin_iso,
            "end": self.report.end_iso,
            "source_ip": r.source_ip,
            "rdns": self.rdns,
            "service": self.service.name if self.service else "",
            "count": r.count,
            "disposition": r.disposition,
            "reporter_dkim": r.eval_dkim,
            "reporter_spf": r.eval_spf,
            "dkim_domains": " ".join(f"{d.domain}:{d.result}" for d in r.dkim),
            "spf_domains": " ".join(f"{s.domain}:{s.result}" for s in r.spf),
            "envelope_from": r.envelope_from,
            "spf_aligned": self.spf_aligned,
            "dkim_aligned": self.dkim_aligned,
            "dmarc_pass": self.dmarc_pass,
            "classification": self.classification,
            "fixes": " | ".join(self.fixes),
        }


@dataclass
class Source:
    """Aggregated volume for one sending IP within one policy domain."""

    domain: str
    ip: str
    service: str
    rdns: str
    classification: str
    count: int = 0
    passing: int = 0
    header_from: set[str] = field(default_factory=set)
    fixes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "ip": self.ip,
            "service": self.service,
            "rdns": self.rdns,
            "classification": self.classification,
            "count": self.count,
            "dmarc_pass": self.passing,
            "header_from": sorted(self.header_from),
            "fixes": self.fixes,
        }


@dataclass
class Verdict:
    status: str  # ready | not-ready | need-more-data | at-reject | no-data
    current: str
    next: str
    legit_total: int
    legit_failing: int
    loss_pct: float
    message: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "current_policy": self.current,
            "next_policy": self.next,
            "legit_messages": self.legit_total,
            "legit_failing": self.legit_failing,
            "estimated_loss_pct": round(self.loss_pct, 2),
            "message": self.message,
        }


@dataclass
class DomainSummary:
    domain: str
    reports: int = 0
    reporters: set[str] = field(default_factory=set)
    begin: int = 0
    end: int = 0
    policy_p: str = "none"
    policy_sp: str = ""
    policy_pct: int = 100
    adkim: str = "r"
    aspf: str = "r"
    total: int = 0
    dmarc_pass: int = 0
    spf_aligned: int = 0
    dkim_aligned: int = 0
    reporter_pass: int = 0
    dispositions: dict[str, int] = field(default_factory=dict)
    by_class: dict[str, int] = field(default_factory=lambda: dict.fromkeys(CLASSES, 0))
    sources: list[Source] = field(default_factory=list)
    fixes: dict[str, list[str]] = field(default_factory=dict)
    verdict: Verdict | None = None
    _latest_end: int = -1

    @property
    def days(self) -> float:
        if not self.begin or not self.end or self.end <= self.begin:
            return 0.0
        return (self.end - self.begin) / 86400

    def pct(self, n: int) -> float:
        return (100.0 * n / self.total) if self.total else 0.0

    def as_dict(self) -> dict[str, Any]:
        from .parse import _iso

        return {
            "domain": self.domain,
            "reports": self.reports,
            "reporters": sorted(self.reporters),
            "begin": _iso(self.begin),
            "end": _iso(self.end),
            "days": round(self.days, 1),
            "policy": {
                "p": self.policy_p,
                "sp": self.policy_sp,
                "pct": self.policy_pct,
                "adkim": self.adkim,
                "aspf": self.aspf,
            },
            "messages": self.total,
            "dmarc_pass": self.dmarc_pass,
            "dmarc_pass_pct": round(self.pct(self.dmarc_pass), 2),
            "spf_aligned_pct": round(self.pct(self.spf_aligned), 2),
            "dkim_aligned_pct": round(self.pct(self.dkim_aligned), 2),
            "reporter_pass_pct": round(self.pct(self.reporter_pass), 2),
            "dispositions": dict(sorted(self.dispositions.items())),
            "classification": self.by_class,
            "fixes": self.fixes,
            "verdict": self.verdict.as_dict() if self.verdict else None,
            "sources": [s.as_dict() for s in self.sources],
        }


@dataclass
class Analysis:
    domains: list[DomainSummary]
    rows: list[Row]
    duplicates: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "reports": len({(r.report.org_name, r.report.report_id) for r in self.rows}),
            "duplicates_skipped": self.duplicates,
            "domains": [d.as_dict() for d in self.domains],
        }


def dedupe(reports: list[Report]) -> tuple[list[Report], int]:
    seen: set[tuple[str, str]] = set()
    out: list[Report] = []
    for r in reports:
        if r.key in seen:
            continue
        seen.add(r.key)
        out.append(r)
    return out, len(reports) - len(out)


def identify(
    record: Record,
    rdns: str,
    custom: list[CustomSender],
) -> Service | None:
    try:
        addr = ipaddress.ip_address(record.source_ip)
    except ValueError:
        addr = None
    if addr is not None:
        for c in custom:
            if addr.version == c.network.version and addr in c.network:
                return c.as_service()
    svc = by_ip(record.source_ip)
    if svc:
        return svc
    for d in record.dkim:
        svc = by_domain(d.domain)
        if svc:
            return svc
    for s in record.spf:
        svc = by_domain(s.domain)
        if svc:
            return svc
    svc = by_domain(record.envelope_from)
    if svc:
        return svc
    return by_rdns(rdns)


def evaluate(
    report: Report,
    record: Record,
    custom: list[CustomSender] | None = None,
    resolver: Callable[[str], str] | None = None,
) -> Row:
    pol = report.policy
    hf = record.header_from
    spf_ok = any(
        s.result == "pass" and s.scope in ("", "mfrom") and aligned(s.domain, hf, pol.aspf)
        for s in record.spf
    )
    dkim_ok = any(d.result == "pass" and aligned(d.domain, hf, pol.adkim) for d in record.dkim)
    passed = spf_ok or dkim_ok
    rdns = resolver(record.source_ip) if resolver else ""
    svc = identify(record, rdns, custom or [])
    own_signature = any(aligned(d.domain, hf, "r") for d in record.dkim)
    spf_any_pass = any(s.result == "pass" for s in record.spf)

    fixes: list[str] = []
    if not passed:
        if pol.adkim == "s" and any(
            d.result == "pass" and aligned(d.domain, hf, "r") for d in record.dkim
        ):
            fixes.append(
                f"Alignment: DKIM passes for a subdomain or parent of {hf}, but adkim=s needs an "
                f"exact match. Sign with d={hf} or relax to adkim=r."
            )
        if pol.aspf == "s" and any(
            s.result == "pass" and aligned(s.domain, hf, "r") for s in record.spf
        ):
            fixes.append(
                f"Alignment: SPF passes for a subdomain or parent of {hf}, but aspf=s needs an "
                f"exact match. Use {hf} as the return path or relax to aspf=r."
            )
    if passed:
        cls = ALIGNED
        if svc is None and dkim_ok and not spf_ok and not spf_any_pass:
            cls = FORWARDING
    elif fixes:
        # Passes relaxed alignment, fails only because the policy is strict.
        cls = MISCONFIGURED
    elif svc is not None:
        cls = MISCONFIGURED
        fixes.append(f"{svc.name}: {svc.dkim_fix}")
        if not spf_ok:
            fixes.append(f"{svc.name}: {svc.spf_fix}")
    elif FORWARD_REASONS.intersection(record.reasons) or own_signature:
        cls = FORWARDING
    else:
        cls = SUSPICIOUS
    return Row(report, record, spf_ok, dkim_ok, passed, svc, rdns, cls, fixes)


def _verdict(d: DomainSummary, max_loss: float, min_messages: int, min_days: float) -> Verdict:
    legit = d.by_class[ALIGNED] + d.by_class[MISCONFIGURED] + d.by_class[FORWARDING]
    failing = sum(s.count - s.passing for s in d.sources if s.classification != SUSPICIOUS)
    loss = (100.0 * failing / legit) if legit else 0.0
    cur = d.policy_p
    nxt = NEXT_POLICY.get(cur, "")
    if d.total == 0:
        return Verdict("no-data", cur, nxt, legit, failing, loss, "No messages in the reports.")
    if not nxt:
        msg = f"Already at p={cur}."
        if d.policy_pct < 100:
            msg += f" pct={d.policy_pct}: raise it to 100 once the loss stays low."
        elif failing:
            msg += f" {loss:.1f}% of legitimate mail is currently rejected; fix the sources below."
        return Verdict("at-reject", cur, nxt, legit, failing, loss, msg)
    if d.total < min_messages or d.days < min_days:
        return Verdict(
            "need-more-data",
            cur,
            nxt,
            legit,
            failing,
            loss,
            f"Only {d.total} messages over {d.days:.1f} days. Collect at least "
            f"{min_messages} messages and {min_days:g} days of reports before changing policy.",
        )
    if loss <= max_loss:
        msg = (
            f"Safe to move from p={cur} to p={nxt}: about {loss:.2f}% of legitimate mail "
            f"would be affected (threshold {max_loss:g}%)."
        )
        if nxt == "quarantine":
            msg += " Start with pct=25, then 50 and 100 while watching new reports."
        return Verdict("ready", cur, nxt, legit, failing, loss, msg)
    return Verdict(
        "not-ready",
        cur,
        nxt,
        legit,
        failing,
        loss,
        f"Not yet: p={nxt} would affect about {loss:.1f}% of legitimate mail "
        f"(threshold {max_loss:g}%). Apply the fixes below and re-check.",
    )


def analyze(
    reports: list[Report],
    *,
    resolve: bool = False,
    resolver: Callable[[str], str] | None = None,
    custom: list[CustomSender] | None = None,
    domain_filter: list[str] | None = None,
    max_loss: float = 2.0,
    min_messages: int = 100,
    min_days: float = 7.0,
) -> Analysis:
    unique, dups = dedupe(reports)
    if resolve and resolver is None:
        resolver = reverse_dns
    wanted = {d.lower().strip(".") for d in domain_filter or []}

    rows: list[Row] = []
    summaries: dict[str, DomainSummary] = {}
    sources: dict[tuple[str, str, str], Source] = {}
    for rep in sorted(unique, key=lambda r: (r.end, r.begin)):
        dom = rep.policy.domain
        if wanted and dom not in wanted:
            continue
        s = summaries.get(dom)
        if s is None:
            s = summaries[dom] = DomainSummary(dom)
        s.reports += 1
        s.reporters.add(rep.org_name)
        if rep.begin:
            s.begin = min(s.begin, rep.begin) if s.begin else rep.begin
        s.end = max(s.end, rep.end)
        if rep.end >= s._latest_end:
            s._latest_end = rep.end
            p = rep.policy
            s.policy_p, s.policy_sp, s.policy_pct = p.p, p.sp, p.pct
            s.adkim, s.aspf = p.adkim, p.aspf
        for rec in rep.records:
            row = evaluate(rep, rec, custom, resolver)
            rows.append(row)
            n = rec.count
            s.total += n
            s.dmarc_pass += n if row.dmarc_pass else 0
            s.spf_aligned += n if row.spf_aligned else 0
            s.dkim_aligned += n if row.dkim_aligned else 0
            if rec.eval_dkim == "pass" or rec.eval_spf == "pass":
                s.reporter_pass += n
            s.dispositions[rec.disposition] = s.dispositions.get(rec.disposition, 0) + n
            s.by_class[row.classification] += n
            key = (dom, rec.source_ip, row.classification)
            src = sources.get(key)
            if src is None:
                src = sources[key] = Source(
                    dom,
                    rec.source_ip,
                    row.service.name if row.service else "",
                    row.rdns,
                    row.classification,
                )
            src.count += n
            src.passing += n if row.dmarc_pass else 0
            src.header_from.add(rec.header_from)
            for f in row.fixes:
                if f not in src.fixes:
                    src.fixes.append(f)
                who, _, fix = f.partition(": ")
                lst = s.fixes.setdefault(who, [])
                if fix not in lst:
                    lst.append(fix)

    grouped: dict[str, list[Source]] = defaultdict(list)
    for src in sources.values():
        grouped[src.domain].append(src)
    order = {c: i for i, c in enumerate((SUSPICIOUS, MISCONFIGURED, FORWARDING, ALIGNED))}
    for dom, s in summaries.items():
        s.sources = sorted(grouped[dom], key=lambda x: (order[x.classification], -x.count, x.ip))
        s.verdict = _verdict(s, max_loss, min_messages, min_days)
    domains = sorted(summaries.values(), key=lambda d: (-d.total, d.domain))
    return Analysis(domains, rows, dups)
