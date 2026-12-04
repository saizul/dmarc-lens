from __future__ import annotations

import pytest
from conftest import FIXTURES, minimal, record

from dmarc_lens import load
from dmarc_lens.analyze import (
    ALIGNED,
    FORWARDING,
    MISCONFIGURED,
    SUSPICIOUS,
    Analysis,
    CustomSender,
    analyze,
)
from dmarc_lens.parse import parse_report


def _one(rec: str, **kw: str) -> tuple[str, list[str]]:
    a = analyze([parse_report(minimal(rec, **kw))])
    row = a.rows[0]
    return row.classification, row.fixes


@pytest.fixture(scope="module")
def fixtures_analysis() -> Analysis:
    reports, _ = load([str(FIXTURES)])
    return analyze(reports)


def test_full_fixture_set(fixtures_analysis: Analysis) -> None:
    a = fixtures_analysis
    assert a.duplicates == 1
    assert [d.domain for d in a.domains] == ["example.com", "shop.example.co.uk"]
    ex = a.domains[0]
    assert ex.total == 1315
    assert ex.reports == 2
    assert ex.by_class == {ALIGNED: 1230, MISCONFIGURED: 40, FORWARDING: 13, SUSPICIOUS: 32}
    assert ex.dmarc_pass == 1238  # 1230 aligned + 8 forwarded with intact DKIM
    assert round(ex.days) == 8
    assert ex.verdict is not None
    assert ex.verdict.status == "not-ready"
    assert ex.verdict.legit_failing == 45  # SendGrid 40 + mailing list 5
    assert ex.verdict.loss_pct == pytest.approx(45 / 1283 * 100)
    assert "SendGrid (Twilio)" in ex.fixes
    spoof = [s for s in ex.sources if s.classification == SUSPICIOUS]
    assert [(s.ip, s.count) for s in spoof] == [("185.220.101.7", 32)]
    assert ex.sources[0].classification == SUSPICIOUS  # worst first


def test_relaxed_alignment_for_subdomain(fixtures_analysis: Analysis) -> None:
    news = [r for r in fixtures_analysis.rows if r.record.header_from == "news.example.com"]
    assert news and all(r.dkim_aligned and r.classification == ALIGNED for r in news)


def test_strict_dkim_alignment_gives_specific_fix(fixtures_analysis: Analysis) -> None:
    shop = fixtures_analysis.domains[1]
    assert shop.policy_p == "quarantine" and shop.adkim == "s" and shop.policy_pct == 50
    assert shop.by_class[MISCONFIGURED] == 14
    assert any("adkim=s" in f for f in shop.fixes["Alignment"])
    assert shop.verdict is not None and shop.verdict.status == "need-more-data"


def test_max_loss_threshold_flips_verdict() -> None:
    reports, _ = load([str(FIXTURES)])
    a = analyze(reports, max_loss=5)
    v = a.domains[0].verdict
    assert v is not None and v.status == "ready" and v.next == "quarantine"
    assert "pct=25" in v.message


def test_domain_filter() -> None:
    reports, _ = load([str(FIXTURES)])
    a = analyze(reports, domain_filter=["Shop.Example.co.uk"])
    assert [d.domain for d in a.domains] == ["shop.example.co.uk"]


def test_known_service_by_ip_failing_alignment() -> None:
    cls, fixes = _one(
        record("167.89.1.1", 10, dkim=[("sendgrid.net", "pass")], spf=[("sendgrid.net", "pass")])
    )
    assert cls == MISCONFIGURED
    assert len(fixes) == 2 and all(f.startswith("SendGrid") for f in fixes)


def test_known_service_by_dkim_domain_when_ip_unknown() -> None:
    cls, fixes = _one(record("192.0.2.200", 3, dkim=[("mcsv.net", "pass")]))
    assert cls == MISCONFIGURED
    assert "k2._domainkey" in fixes[0]


def test_own_server_passing_spf_is_aligned() -> None:
    cls, fixes = _one(record("192.0.2.10", 5, spf=[("example.com", "pass")]))
    assert (cls, fixes) == (ALIGNED, [])


def test_unknown_esp_with_aligned_dkim_is_aligned_not_forwarding() -> None:
    cls, _ = _one(
        record("192.0.2.11", 5, dkim=[("example.com", "pass")], spf=[("esp.example", "pass")])
    )
    assert cls == ALIGNED


def test_forwarder_with_intact_dkim() -> None:
    cls, _ = _one(
        record("192.0.2.12", 5, dkim=[("example.com", "pass")], spf=[("example.com", "fail")])
    )
    assert cls == FORWARDING


def test_forwarder_by_reason_or_broken_own_signature() -> None:
    assert _one(record("192.0.2.13", reasons=["forwarded"]))[0] == FORWARDING
    assert _one(record("192.0.2.14", dkim=[("example.com", "fail")]))[0] == FORWARDING


def test_spoofing() -> None:
    cls, fixes = _one(record("203.0.113.66", 50, spf=[("attacker.example", "pass")]))
    assert (cls, fixes) == (SUSPICIOUS, [])


def test_custom_sender_marks_own_range() -> None:
    rep = parse_report(minimal(record("203.0.113.10", 4, spf=[("example.com", "fail")])))
    a = analyze([rep], custom=[CustomSender.parse("Office relay=203.0.113.0/24")])
    row = a.rows[0]
    assert row.classification == MISCONFIGURED
    assert any("ip4:203.0.113.0/24" in f for f in row.fixes)


def test_custom_sender_parse_errors() -> None:
    with pytest.raises(ValueError, match="NAME=CIDR"):
        CustomSender.parse("203.0.113.0/24")
    with pytest.raises(ValueError):
        CustomSender.parse("x=not-an-ip")


def test_resolver_used_for_identification() -> None:
    rep = parse_report(minimal(record("192.0.2.77", 2, spf=[("example.com", "fail")])))
    seen: list[str] = []

    def fake(ip: str) -> str:
        seen.append(ip)
        return "o1.ptr1234.sendgrid.net"

    a = analyze([rep], resolve=True, resolver=fake)
    assert seen == ["192.0.2.77"]
    assert a.rows[0].service is not None and a.rows[0].service.key == "sendgrid"
    assert a.domains[0].sources[0].rdns == "o1.ptr1234.sendgrid.net"


def test_ipv6_service_match() -> None:
    cls, _ = _one(record("2607:f8b0:4864:20::42f", 1, spf=[("example.com", "fail")]))
    assert cls == MISCONFIGURED


def test_policy_from_latest_report_and_verdicts() -> None:
    old = parse_report(
        minimal(
            record("192.0.2.1", 200, spf=[("example.com", "pass")]),
            report_id="a",
            begin=1795132800,
            end=1795219199,
        )
    )
    new = parse_report(
        minimal(
            record("192.0.2.1", 200, spf=[("example.com", "pass")]),
            p="quarantine",
            report_id="b",
            begin=1795737600,
            end=1795823999,
        )
    )
    a = analyze([new, old])
    d = a.domains[0]
    assert d.policy_p == "quarantine"
    assert d.verdict is not None and d.verdict.status == "ready" and d.verdict.next == "reject"

    rej = parse_report(minimal(record("192.0.2.1", 5, spf=[("example.com", "pass")]), p="reject"))
    v = analyze([rej]).domains[0].verdict
    assert v is not None and v.status == "at-reject"


def test_duplicate_reports_counted_once(google_xml: bytes) -> None:
    a = analyze([parse_report(google_xml), parse_report(google_xml)])
    assert a.duplicates == 1
    assert a.domains[0].total == 990
