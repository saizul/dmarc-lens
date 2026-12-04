from __future__ import annotations

import gzip
import io
import zipfile
from pathlib import Path

import pytest
from conftest import FIXTURES

from dmarc_lens import ingest, load
from dmarc_lens.ingest import Blob, IngestError, collect, expand, gunzip, unzip


def test_fixture_folder_finds_every_format() -> None:
    res = collect([str(FIXTURES)])
    sources = sorted(b.source for b in res.blobs)
    assert any(s.endswith(".xml") for s in sources)
    assert any(".xml.gz" in s for s in sources)
    assert any("yahoo-report.eml#yahoo.zip:" in s for s in sources)
    assert any("archive.mbox[msg 1]" in s for s in sources)
    joined = "\n".join(res.warnings)
    assert "zip bomb" in joined
    assert "DOCTYPE" not in joined  # the XML safety check happens at parse time
    assert "notes.txt: not XML" in joined


def test_load_reports_and_warnings() -> None:
    reports, warnings = load([str(FIXTURES)])
    assert len(reports) == 4  # google twice (xml + mbox), microsoft, yahoo
    assert sum("DOCTYPE or ENTITY" in w for w in warnings) == 2


def test_gunzip_cap() -> None:
    data = gzip.compress(b"<a/>" + b" " * 5000)
    assert gunzip(data, limit=10_000).startswith(b"<a/>")
    with pytest.raises(IngestError, match="zip bomb"):
        gunzip(data, limit=100)


def test_truncated_gzip() -> None:
    data = gzip.compress(b"<feedback/>" * 100)
    with pytest.raises(IngestError, match="truncated"):
        gunzip(data[: len(data) // 2])


def _zip(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return buf.getvalue()


def test_zip_members_and_caps(monkeypatch: pytest.MonkeyPatch) -> None:
    data = _zip({"a.xml": b"<feedback/>", "b.xml.gz": gzip.compress(b"<feedback/>")})
    blobs = list(expand(Blob("x.zip", data)))
    assert [b.source for b in blobs] == ["x.zip:a.xml", "x.zip:b.xml.gz"]
    assert all(b.data == b"<feedback/>" for b in blobs)

    with pytest.raises(IngestError, match="too large"):
        list(unzip(_zip({"big.xml": b"x" * 2000}), "big.zip", limit=1000))

    monkeypatch.setattr(ingest, "MAX_ZIP_MEMBERS", 2)
    many = _zip({f"{i}.xml": b"<feedback/>" for i in range(3)})
    with pytest.raises(IngestError, match="members"):
        list(unzip(many, "many.zip"))


def test_bad_zip() -> None:
    with pytest.raises(IngestError, match="bad zip"):
        list(expand(Blob("x.zip", b"PK\x03\x04garbage")))


def test_nesting_limit() -> None:
    data = b"<feedback/>"
    for _ in range(ingest.MAX_DEPTH + 2):
        data = gzip.compress(data)
    with pytest.raises(IngestError, match="nested too deeply"):
        list(expand(Blob("deep.gz", data)))


def test_detection_ignores_extension(tmp_path: Path) -> None:
    p = tmp_path / "report.txt"
    p.write_bytes(gzip.compress(b"\xef\xbb\xbf  <feedback/>"))
    res = collect([str(p)])
    assert len(res.blobs) == 1 and not res.warnings


def test_hidden_files_skipped_and_missing_file_warned(tmp_path: Path) -> None:
    (tmp_path / ".DS_Store").write_bytes(b"\x00\x01")
    (tmp_path / "r.xml").write_bytes(b"<feedback/>")
    res = collect([str(tmp_path), str(tmp_path / "missing.xml")])
    assert len(res.blobs) == 1
    assert len(res.warnings) == 1 and "missing.xml" in res.warnings[0]


def test_email_ignores_non_report_attachments() -> None:
    raw = (FIXTURES / "yahoo-report.eml").read_bytes()
    blobs = list(expand(Blob("m.eml", raw)))
    assert len(blobs) == 1  # body text part is not treated as a report
