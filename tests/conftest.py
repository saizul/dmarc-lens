from __future__ import annotations

from pathlib import Path

import pytest

HERE = Path(__file__).parent
FIXTURES = HERE / "fixtures"
SRC = HERE / "fixture-src"


@pytest.fixture
def google_xml() -> bytes:
    return (SRC / "google-example.com.xml").read_bytes()


@pytest.fixture
def microsoft_xml() -> bytes:
    return (SRC / "microsoft-example.com.xml").read_bytes()


@pytest.fixture
def yahoo_xml() -> bytes:
    return (SRC / "yahoo-shop.example.co.uk.xml").read_bytes()


def minimal(
    records: str,
    *,
    domain: str = "example.com",
    p: str = "none",
    adkim: str = "r",
    aspf: str = "r",
    org: str = "reporter.example",
    report_id: str = "r1",
    begin: int = 1795132800,
    end: int = 1795219199,
) -> bytes:
    """Build a small aggregate report; ``records`` is raw <record> XML."""
    return (
        f"<feedback><report_metadata><org_name>{org}</org_name><report_id>{report_id}"
        f"</report_id><date_range><begin>{begin}</begin><end>{end}</end></date_range>"
        f"</report_metadata><policy_published><domain>{domain}</domain><adkim>{adkim}</adkim>"
        f"<aspf>{aspf}</aspf><p>{p}</p></policy_published>{records}</feedback>"
    ).encode()


def record(
    ip: str,
    count: int = 1,
    *,
    header_from: str = "example.com",
    dkim: list[tuple[str, str]] | None = None,
    spf: list[tuple[str, str]] | None = None,
    reasons: list[str] | None = None,
) -> str:
    reason_xml = "".join(f"<reason><type>{r}</type></reason>" for r in reasons or [])
    dk = "".join(f"<dkim><domain>{d}</domain><result>{r}</result></dkim>" for d, r in dkim or [])
    sp = "".join(f"<spf><domain>{d}</domain><result>{r}</result></spf>" for d, r in spf or [])
    return (
        f"<record><row><source_ip>{ip}</source_ip><count>{count}</count><policy_evaluated>"
        f"<disposition>none</disposition><dkim>fail</dkim><spf>fail</spf>{reason_xml}"
        f"</policy_evaluated></row><identifiers><header_from>{header_from}</header_from>"
        f"</identifiers><auth_results>{dk}{sp}</auth_results></record>"
    )
