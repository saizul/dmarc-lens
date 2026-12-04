from __future__ import annotations

import pytest

from dmarc_lens.domains import aligned, org_domain


@pytest.mark.parametrize(
    ("domain", "org"),
    [
        ("example.com", "example.com"),
        ("mail.news.example.com", "example.com"),
        ("Example.COM.", "example.com"),
        ("shop.example.co.uk", "example.co.uk"),
        ("a.b.example.com.bd", "example.com.bd"),
        ("bounce.example.com.au", "example.com.au"),
        ("tenant.onmicrosoft.com", "tenant.onmicrosoft.com"),
        ("localhost", "localhost"),
    ],
)
def test_org_domain(domain: str, org: str) -> None:
    assert org_domain(domain) == org


def test_relaxed_and_strict_alignment() -> None:
    assert aligned("mail.example.com", "example.com", "r")
    assert aligned("example.com", "news.example.com", "r")
    assert not aligned("mail.example.com", "example.com", "s")
    assert aligned("EXAMPLE.com.", "example.com", "s")
    assert not aligned("example.co.uk", "other.co.uk", "r")
    assert not aligned("sendgrid.net", "example.com", "r")
    assert not aligned("", "example.com", "r")
