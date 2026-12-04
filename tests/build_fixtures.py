"""Regenerate the binary fixtures (gz, zip, eml, mbox) from the XML sources.

Run from the repository root: python tests/build_fixtures.py
"""

from __future__ import annotations

import gzip
import io
import zipfile
from email.message import EmailMessage
from pathlib import Path

HERE = Path(__file__).parent / "fixtures"
SRC = Path(__file__).parent / "fixture-src"


def gz(data: bytes) -> bytes:
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as fh:
        fh.write(data)
    return buf.getvalue()


def zipped(name: str, data: bytes) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        info = zipfile.ZipInfo(name, date_time=(2026, 11, 29, 0, 0, 0))
        info.compress_type = zipfile.ZIP_DEFLATED
        zf.writestr(info, data)
    return buf.getvalue()


def mail(subject: str, filename: str, payload: bytes, maintype: str, subtype: str) -> bytes:
    msg = EmailMessage()
    msg["From"] = "noreply-dmarc-support@reporter.example"
    msg["To"] = "dmarc@example.com"
    msg["Subject"] = subject
    msg["Date"] = "Sat, 29 Nov 2026 08:00:00 +0000"
    msg["Message-ID"] = f"<{filename}@reporter.example>"
    msg.set_content("This is an aggregate report from reporter.example.")
    msg.add_attachment(payload, maintype=maintype, subtype=subtype, filename=filename)
    return bytes(msg)


def main() -> None:
    google = (SRC / "google-example.com.xml").read_bytes()
    microsoft = (SRC / "microsoft-example.com.xml").read_bytes()
    yahoo = (SRC / "yahoo-shop.example.co.uk.xml").read_bytes()

    (HERE / "google.com!example.com!1795132800!1795219200.xml").write_bytes(google)
    (
        HERE / "enterprise.protection.outlook.com!example.com!1795737600!1795824000.xml.gz"
    ).write_bytes(gz(microsoft))
    yzip = zipped("yahoo.com!shop.example.co.uk!1795824000!1795910400.xml", yahoo)
    (HERE / "yahoo-report.eml").write_bytes(
        mail("Report Domain: shop.example.co.uk", "yahoo.zip", yzip, "application", "zip")
    )
    dup = mail(
        "Report Domain: example.com Submitter: google.com",
        "google.com!example.com!1795132800!1795219200.xml.gz",
        gz(google),
        "application",
        "gzip",
    )
    (HERE / "archive.mbox").write_bytes(
        b"From noreply-dmarc-support@google.com Sat Nov 29 08:00:00 2026\n" + dup + b"\n"
    )
    bad = HERE / "bad"
    bad.mkdir(exist_ok=True)
    (bad / "bomb.xml.gz").write_bytes(gz(b"<feedback>" + b" " * (60 * 1024 * 1024)))


if __name__ == "__main__":
    main()
