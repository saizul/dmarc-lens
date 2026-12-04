from __future__ import annotations

import pytest
from conftest import minimal, record

from dmarc_lens.parse import ReportError, UnsafeXMLError, parse_report


def test_rfc7489_report(google_xml: bytes) -> None:
    r = parse_report(google_xml, "g.xml")
    assert r.org_name == "google.com"
    assert r.report_id == "17592186044416123456"
    assert r.policy.domain == "example.com"
    assert (r.policy.p, r.policy.adkim, r.policy.aspf, r.policy.pct) == ("none", "r", "r", 100)
    assert r.begin_iso == "2026-11-20"
    assert len(r.records) == 5
    first = r.records[0]
    assert first.source_ip == "209.85.220.41"
    assert first.count == 900
    assert first.dkim[0].domain == "example.com" and first.dkim[0].selector == "google"
    assert first.spf[0].scope == "mfrom"


def test_dmarcbis_namespace_and_quirks(microsoft_xml: bytes) -> None:
    r = parse_report(microsoft_xml)
    assert r.policy.domain == "example.com"  # "Example.COM." normalised
    assert r.policy.p == "none"  # upper case
    assert r.policy.testing == "n"
    assert r.report_id == "8a1c2f0e9b6d4a3e8f7c6b5a4d3e2f1a"  # whitespace trimmed
    assert r.records[0].dkim[0].result == "pass"  # "Pass"
    assert r.records[0].spf[0].result == "pass"  # "PASS"
    assert r.records[0].envelope_to == "outlook.com"
    assert r.records[1].reasons == ["mailing_list"]
    assert [d.domain for d in r.records[1].dkim] == ["example.com", "lists.example.org"]


def test_missing_optional_elements_use_defaults() -> None:
    xml = (
        b"<feedback><report_metadata><report_id>z</report_id></report_metadata>"
        b"<policy_published><domain>example.org</domain></policy_published>"
        b"<record><row><source_ip>192.0.2.1</source_ip></row></record></feedback>"
    )
    r = parse_report(xml)
    assert r.org_name == "unknown reporter"
    assert r.policy.p == "none" and r.policy.pct == 100
    rec = r.records[0]
    assert rec.count == 1
    assert rec.header_from == "example.org"
    assert rec.dkim == [] and rec.spf == []


def test_bad_count_and_pct_do_not_crash() -> None:
    xml = minimal(record("192.0.2.1", 1).replace("<count>1</count>", "<count>7.0</count>"))
    xml = xml.replace(b"<p>none</p>", b"<p>none</p><pct>abc</pct>")
    r = parse_report(xml)
    assert r.records[0].count == 7
    assert r.policy.pct == 100


def test_record_without_ip_is_skipped() -> None:
    r = parse_report(minimal(record("")))
    assert r.records == []


@pytest.mark.parametrize(
    "payload",
    [
        b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><feedback/>',
        b"<!doctype feedback SYSTEM 'http://evil.example/x.dtd'><feedback/>",
        b"<feedback><!ENTITY x 'y'></feedback>",
        b"<!  DOCTYPE feedback><feedback/>",
    ],
)
def test_unsafe_xml_rejected(payload: bytes) -> None:
    with pytest.raises(UnsafeXMLError):
        parse_report(payload)


def test_not_a_report() -> None:
    with pytest.raises(ReportError, match="expected <feedback>"):
        parse_report(b"<html><body>hi</body></html>")
    with pytest.raises(ReportError, match="invalid XML"):
        parse_report(b"<feedback><oops></feedback>")
    with pytest.raises(ReportError, match="report_id"):
        parse_report(b"<feedback><report_metadata/></feedback>")
    with pytest.raises(ReportError, match="domain"):
        parse_report(
            b"<feedback><report_metadata><report_id>1</report_id></report_metadata></feedback>"
        )
