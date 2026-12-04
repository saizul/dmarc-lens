"""Organizational domain and DMARC identifier alignment.

DMARC relaxed alignment compares *organizational* domains, which properly needs
the Public Suffix List. To stay offline and dependency-free we ship the
multi-label public suffixes that matter for mail (country second-level
domains and the common hosted platforms). For anything else the registrable
domain is the last two labels, which is right for the vast majority of
sending domains.
"""

from __future__ import annotations

_CC_SLD = [
    "ac",
    "co",
    "com",
    "edu",
    "gov",
    "govt",
    "gen",
    "info",
    "ltd",
    "me",
    "mil",
    "net",
    "nic",
    "nom",
    "org",
    "plc",
    "sch",
    "web",
    "firm",
    "biz",
    "int",
    "ind",
    "store",
    "pro",
    "gob",
    "gouv",
    "tm",
    "or",
    "ne",
    "go",
    "lg",
]

_CC = [
    "ae",
    "ar",
    "at",
    "au",
    "bd",
    "br",
    "bh",
    "cn",
    "co",
    "cr",
    "cy",
    "do",
    "ec",
    "eg",
    "et",
    "fj",
    "gh",
    "gr",
    "gt",
    "hk",
    "id",
    "il",
    "in",
    "jm",
    "jo",
    "jp",
    "ke",
    "kh",
    "kr",
    "kw",
    "lb",
    "lk",
    "ly",
    "ma",
    "mm",
    "mt",
    "mx",
    "my",
    "mz",
    "na",
    "ng",
    "ni",
    "np",
    "nz",
    "om",
    "pa",
    "pe",
    "pg",
    "ph",
    "pk",
    "pr",
    "py",
    "qa",
    "sa",
    "sb",
    "sg",
    "sl",
    "sv",
    "sy",
    "th",
    "tj",
    "tn",
    "tr",
    "tt",
    "tw",
    "tz",
    "ua",
    "ug",
    "uk",
    "uy",
    "uz",
    "ve",
    "vn",
    "ye",
    "za",
    "zm",
    "zw",
]

_EXTRA = {
    "blogspot.com",
    "github.io",
    "herokuapp.com",
    "netlify.app",
    "vercel.app",
    "pages.dev",
    "workers.dev",
    "azurewebsites.net",
    "cloudfront.net",
    "appspot.com",
    "firebaseapp.com",
    "web.app",
    "onmicrosoft.com",
    "myshopify.com",
    "wixsite.com",
}

PUBLIC_SUFFIXES: frozenset[str] = frozenset(
    {f"{sld}.{cc}" for cc in _CC for sld in _CC_SLD} | _EXTRA
)


def clean(domain: str) -> str:
    return domain.strip().strip(".").lower()


def org_domain(domain: str) -> str:
    """Return the organizational (registrable) domain of ``domain``."""
    d = clean(domain)
    labels = d.split(".")
    if len(labels) <= 2:
        return d
    for n in (3, 2):
        if len(labels) > n and ".".join(labels[-n:]) in PUBLIC_SUFFIXES:
            return ".".join(labels[-(n + 1) :])
    if ".".join(labels[-2:]) in PUBLIC_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def aligned(auth_domain: str, from_domain: str, mode: str = "r") -> bool:
    """True when ``auth_domain`` aligns with ``from_domain`` under ``mode`` (r or s)."""
    a, f = clean(auth_domain), clean(from_domain)
    if not a or not f:
        return False
    if mode == "s":
        return a == f
    return org_domain(a) == org_domain(f)
