"""Offline table of well-known email sending services.

A source is matched to a service by, in order: its IP address against known
ranges, the DKIM signing domains in the report, the SPF/envelope domain, and
(only with ``--resolve``) its reverse DNS name. The ranges are hints, not an
authoritative list: providers add ranges over time, which is why the domain
and reverse DNS hints exist as a second line of evidence.
"""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass
from functools import cache, lru_cache


@dataclass(frozen=True)
class Service:
    key: str
    name: str
    networks: tuple[str, ...]
    domain_hints: tuple[str, ...]
    rdns_hints: tuple[str, ...]
    spf_fix: str
    dkim_fix: str

    def nets(self) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
        return _parsed(self.networks)


@cache
def _parsed(
    networks: tuple[str, ...],
) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    return tuple(ipaddress.ip_network(n, strict=False) for n in networks)


SERVICES: tuple[Service, ...] = (
    Service(
        "google",
        "Google Workspace / Gmail",
        (
            "209.85.128.0/17",
            "74.125.0.0/16",
            "64.233.160.0/19",
            "66.102.0.0/20",
            "66.249.80.0/20",
            "72.14.192.0/18",
            "108.177.8.0/21",
            "108.177.96.0/19",
            "172.217.0.0/19",
            "173.194.0.0/16",
            "216.58.192.0/19",
            "216.239.32.0/19",
            "35.190.247.0/24",
            "35.191.0.0/16",
            "130.211.0.0/22",
            "2001:4860:4000::/36",
            "2404:6800:4000::/36",
            "2607:f8b0:4000::/36",
            "2800:3f0:4000::/36",
            "2a00:1450:4000::/36",
            "2c0f:fb50:4000::/36",
        ),
        ("google.com", "googlemail.com", "gappssmtp.com"),
        ("google.com", "googleusercontent.com"),
        "Add include:_spf.google.com to the domain's SPF record.",
        "Admin console > Apps > Google Workspace > Gmail > Authenticate email: generate a "
        "DKIM key, publish the google._domainkey TXT record, then click Start authentication.",
    ),
    Service(
        "microsoft",
        "Microsoft 365 / Exchange Online",
        (
            "40.92.0.0/15",
            "40.107.0.0/16",
            "52.100.0.0/14",
            "104.47.0.0/17",
            "2a01:111:f400::/48",
            "2a01:111:f403::/48",
        ),
        ("onmicrosoft.com", "outlook.com", "protection.outlook.com", "microsoft.com"),
        ("outbound.protection.outlook.com", "protection.outlook.com"),
        "Add include:spf.protection.outlook.com to the domain's SPF record.",
        "Microsoft Defender portal > Email authentication settings > DKIM: publish the "
        "selector1/selector2._domainkey CNAME records and enable signing for the domain.",
    ),
    Service(
        "amazonses",
        "Amazon SES",
        (
            "54.240.0.0/18",
            "23.249.208.0/20",
            "23.251.224.0/19",
            "76.223.128.0/19",
            "76.223.176.0/20",
            "199.127.232.0/22",
            "199.255.192.0/22",
            "69.169.224.0/20",
            "206.55.144.0/20",
        ),
        ("amazonses.com",),
        ("amazonses.com", "smtp-out.amazonses.com"),
        "Configure a custom MAIL FROM domain in SES (e.g. bounce.yourdomain) and publish its "
        "MX and v=spf1 include:amazonses.com record, so SPF aligns with your domain.",
        "Verify the domain in SES with Easy DKIM and publish the three _domainkey CNAME records.",
    ),
    Service(
        "sendgrid",
        "SendGrid (Twilio)",
        (
            "167.89.0.0/17",
            "149.72.0.0/16",
            "198.21.0.0/21",
            "208.117.48.0/20",
            "50.31.32.0/19",
            "168.245.0.0/17",
            "198.37.144.0/20",
            "159.183.0.0/16",
        ),
        ("sendgrid.net", "sendgrid.com"),
        ("sendgrid.net",),
        "Complete SendGrid Domain Authentication: the em<number> CNAME makes the return path "
        "your subdomain, so SPF aligns.",
        "Complete SendGrid Domain Authentication and publish the s1._domainkey and "
        "s2._domainkey CNAME records.",
    ),
    Service(
        "mailgun",
        "Mailgun",
        (
            "69.72.32.0/20",
            "159.135.224.0/20",
            "166.78.68.0/22",
            "198.61.254.0/23",
            "209.61.151.0/24",
            "161.38.192.0/20",
            "143.55.224.0/21",
        ),
        ("mailgun.org", "mailgun.net", "mailgun.info"),
        ("mailgun.net", "mailgun.org"),
        "Send from a verified Mailgun domain (e.g. mg.yourdomain) and add include:mailgun.org "
        "to that domain's SPF record.",
        "Publish the DKIM TXT record Mailgun shows for your sending domain "
        "(e.g. pic._domainkey or mx._domainkey).",
    ),
    Service(
        "mailchimp",
        "Mailchimp / Mandrill",
        ("198.2.128.0/18", "205.201.128.0/20", "148.105.0.0/16", "139.180.17.0/24"),
        ("mcsv.net", "mcdlv.net", "mandrillapp.com", "mailchimpapp.net", "rsgsv.net"),
        ("mcsv.net", "mcdlv.net", "mandrillapp.com", "rsgsv.net"),
        "SPF cannot align for Mailchimp campaigns (the return path is Mailchimp's); rely on "
        "DKIM alignment instead.",
        "Mailchimp > Domains > Authenticate: publish the k2._domainkey and k3._domainkey CNAME "
        "records (Mandrill: mandrill._domainkey TXT).",
    ),
    Service(
        "brevo",
        "Brevo (Sendinblue)",
        (
            "185.41.28.0/22",
            "185.107.232.0/22",
            "212.146.192.0/19",
            "77.32.148.0/22",
            "1.179.112.0/20",
        ),
        ("sendinblue.com", "brevo.com", "brevosend.com", "sender-sib.com", "sib.email"),
        ("sendinblue.com", "brevo.com", "smtp-relay.brevo.com"),
        "Add include:spf.brevo.com to the domain's SPF record.",
        "Brevo > Senders, domains > Authenticate the domain: publish the brevo1._domainkey and "
        "brevo2._domainkey records.",
    ),
    Service(
        "zoho",
        "Zoho Mail",
        ("136.143.160.0/19", "204.141.32.0/23", "135.84.80.0/22", "165.173.128.0/18"),
        ("zoho.com", "zohomail.com", "zoho.eu", "zoho.in"),
        ("zoho.com", "zohomail.com", "zoho.eu", "zoho.in"),
        "Add include:zohomail.com (or include:zoho.com on older setups) to the SPF record.",
        "Zoho Mail admin > Domains > Email configuration > DKIM: add a selector, publish the TXT "
        "record and verify.",
    ),
    Service(
        "postmark",
        "Postmark",
        ("50.31.156.0/24", "104.245.209.192/26", "3.134.147.250/32", "50.31.205.0/24"),
        ("mtasv.net", "postmarkapp.com", "pm.mtasv.net"),
        ("mtasv.net",),
        "Add a custom Return-Path: CNAME pm-bounces.yourdomain to pm.mtasv.net in Postmark.",
        "Publish the <date>pm._domainkey TXT record shown in Postmark > Sender signatures.",
    ),
    Service(
        "sparkpost",
        "SparkPost (Bird)",
        ("192.174.80.0/20", "147.253.208.0/20", "18.236.253.72/29"),
        ("sparkpostmail.com", "sparkpost.com"),
        ("sparkpostmail.com", "sparkpost.com"),
        "Add a SparkPost bounce domain (CNAME to sparkpostmail.com) so SPF aligns.",
        "Verify the sending domain in SparkPost and publish its scph<id>._domainkey TXT record.",
    ),
    Service(
        "hubspot",
        "HubSpot",
        ("143.244.80.0/20", "158.247.16.0/20", "3.93.157.0/24", "3.210.190.0/24"),
        ("hubspotemail.net", "hubspot.com", "hubspotstarter.net", "hs-email.net"),
        ("hubspotemail.net", "hubspot.net"),
        "HubSpot's return path is its own; rely on DKIM, or use a dedicated IP with a custom "
        "return path for SPF alignment.",
        "HubSpot > Settings > Domains & URLs > Email sending domain: publish the hs1-<id> and "
        "hs2-<id>._domainkey CNAME records.",
    ),
    Service(
        "salesforce",
        "Salesforce / Marketing Cloud",
        (
            "13.110.208.0/21",
            "13.110.216.0/22",
            "13.110.224.0/20",
            "13.111.0.0/16",
            "136.147.128.0/20",
            "136.147.176.0/20",
            "96.43.144.0/20",
            "161.71.32.0/19",
        ),
        ("salesforce.com", "exacttarget.com", "mc.salesforce.com", "force.com"),
        ("salesforce.com", "exacttarget.com"),
        "Add include:_spf.salesforce.com to the SPF record (Marketing Cloud: set up a Sender "
        "Authentication Package).",
        "Salesforce Setup > DKIM Keys: create a key, publish both CNAME records and activate it.",
    ),
)

BY_KEY = {s.key: s for s in SERVICES}


def _suffix_match(domain: str, hints: tuple[str, ...]) -> bool:
    d = domain.lower().strip(".")
    return any(d == h or d.endswith("." + h) for h in hints)


def by_ip(ip: str) -> Service | None:
    try:
        addr = ipaddress.ip_address(ip.strip())
    except ValueError:
        return None
    for s in SERVICES:
        for net in s.nets():
            if addr.version == net.version and addr in net:
                return s
    return None


def by_domain(domain: str) -> Service | None:
    if not domain:
        return None
    for s in SERVICES:
        if _suffix_match(domain, s.domain_hints):
            return s
    return None


def by_rdns(name: str) -> Service | None:
    if not name:
        return None
    for s in SERVICES:
        if _suffix_match(name, s.rdns_hints):
            return s
    return None


@lru_cache(maxsize=4096)
def reverse_dns(ip: str, timeout: float = 2.0) -> str:
    """Best-effort PTR lookup; returns '' on any failure."""
    old = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(timeout)
        return socket.gethostbyaddr(ip)[0].lower().rstrip(".")
    except (OSError, UnicodeError):
        return ""
    finally:
        socket.setdefaulttimeout(old)
