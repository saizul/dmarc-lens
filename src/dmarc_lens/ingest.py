"""Find DMARC report XML inside files: plain XML, gzip, zip, .eml and .mbox.

Everything is detected by content (magic bytes), not by file extension, and every
decompression step is capped so a hostile attachment cannot exhaust memory.
"""

from __future__ import annotations

import email
import email.policy
import io
import os
import zipfile
import zlib
from collections.abc import Iterator
from dataclasses import dataclass, field
from email.message import Message
from pathlib import Path

#: Largest decompressed size accepted for one report (real reports are a few MB at most).
MAX_REPORT_BYTES = 50 * 1024 * 1024
#: Largest raw input file read from disk.
MAX_INPUT_BYTES = 200 * 1024 * 1024
#: Maximum members read from one zip archive.
MAX_ZIP_MEMBERS = 200
#: Maximum nesting (mbox -> eml -> zip -> gz ...).
MAX_DEPTH = 4

GZIP_MAGIC = b"\x1f\x8b"
ZIP_MAGIC = b"PK\x03\x04"


class IngestError(Exception):
    """Raised when an input cannot be read safely."""


@dataclass
class Blob:
    """One candidate XML document and where it came from."""

    source: str
    data: bytes


@dataclass
class IngestResult:
    blobs: list[Blob] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def gunzip(data: bytes, limit: int = MAX_REPORT_BYTES) -> bytes:
    """Decompress gzip data, refusing output larger than ``limit`` bytes."""
    d = zlib.decompressobj(wbits=16 + zlib.MAX_WBITS)
    out = d.decompress(data, limit + 1)
    if len(out) > limit or d.unconsumed_tail:
        raise IngestError(f"gzip expands beyond {limit} bytes (possible zip bomb)")
    if not d.eof:
        raise IngestError("truncated gzip data")
    return out


def unzip(data: bytes, source: str, limit: int = MAX_REPORT_BYTES) -> Iterator[Blob]:
    """Yield members of a zip archive, enforcing size and count caps."""
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise IngestError(f"bad zip archive: {exc}") from exc
    with zf:
        infos = [i for i in zf.infolist() if not i.is_dir()]
        if len(infos) > MAX_ZIP_MEMBERS:
            raise IngestError(f"zip has {len(infos)} members, limit is {MAX_ZIP_MEMBERS}")
        for info in infos:
            if info.file_size > limit:
                raise IngestError(
                    f"zip member {info.filename} is {info.file_size} bytes, too large"
                )
            # The header size can lie, so count what we actually read.
            buf = bytearray()
            with zf.open(info) as fh:
                while True:
                    chunk = fh.read(65536)
                    if not chunk:
                        break
                    buf += chunk
                    if len(buf) > limit:
                        raise IngestError(
                            f"zip member {info.filename} expands beyond {limit} bytes"
                        )
            yield Blob(f"{source}:{info.filename}", bytes(buf))


def _looks_like_xml(data: bytes) -> bool:
    head = data[:512].lstrip(b"\xef\xbb\xbf \t\r\n")
    return head.startswith(b"<")


def _looks_like_mbox(data: bytes) -> bool:
    return data.startswith(b"From ")


def _looks_like_email(data: bytes) -> bool:
    head = data[:4096].lower()
    return (
        b"\ncontent-type:" in b"\n" + head
        or head.startswith(b"received:")
        or (b"mime-version:" in head)
    )


def _email_parts(msg: Message, source: str) -> Iterator[Blob]:
    n = 0
    for part in msg.walk():
        if part.is_multipart():
            continue
        payload = part.get_payload(decode=True)
        if not isinstance(payload, bytes) or not payload:
            continue
        ctype = part.get_content_type()
        name = part.get_filename() or ""
        interesting = ctype in {
            "application/gzip",
            "application/x-gzip",
            "application/zip",
            "application/x-zip-compressed",
            "application/x-zip",
            "application/xml",
            "text/xml",
            "application/octet-stream",
        } or name.lower().endswith((".xml", ".gz", ".zip"))
        if not interesting:
            continue
        n += 1
        yield Blob(f"{source}#{name or f'part{n}'}", payload)


def expand(blob: Blob, depth: int = 0) -> Iterator[Blob]:
    """Recursively unwrap a blob until XML documents remain."""
    if depth > MAX_DEPTH:
        raise IngestError(f"{blob.source}: nested too deeply")
    data = blob.data
    if data.startswith(GZIP_MAGIC):
        yield from expand(Blob(blob.source, gunzip(data)), depth + 1)
    elif data.startswith(ZIP_MAGIC):
        for member in unzip(data, blob.source):
            yield from expand(member, depth + 1)
    elif _looks_like_xml(data):
        yield blob
    elif _looks_like_mbox(data):
        for i, raw in enumerate(_split_mbox(data), 1):
            msg = email.message_from_bytes(raw, policy=email.policy.compat32)
            for part in _email_parts(msg, f"{blob.source}[msg {i}]"):
                yield from expand(part, depth + 1)
    elif _looks_like_email(data):
        msg = email.message_from_bytes(data, policy=email.policy.compat32)
        for part in _email_parts(msg, blob.source):
            yield from expand(part, depth + 1)
    else:
        raise IngestError(f"{blob.source}: not XML, gzip, zip or email")


def _split_mbox(data: bytes) -> list[bytes]:
    msgs: list[bytes] = []
    cur: list[bytes] = []
    for line in data.splitlines(keepends=True):
        if line.startswith(b"From ") and cur:
            msgs.append(b"".join(cur[1:]))
            cur = []
        cur.append(line)
    if cur:
        msgs.append(b"".join(cur[1:]))
    return msgs


def iter_files(paths: list[str]) -> Iterator[Path]:
    for p in paths:
        path = Path(p)
        if path.is_dir():
            for root, dirs, files in os.walk(path):
                dirs[:] = sorted(d for d in dirs if not d.startswith("."))
                for f in sorted(files):
                    if not f.startswith("."):
                        yield Path(root) / f
        else:
            yield path


def collect(paths: list[str]) -> IngestResult:
    """Read every file under ``paths`` and return the XML documents found.

    Problems with individual files become warnings so one bad attachment does
    not stop a whole folder from being analysed.
    """
    res = IngestResult()
    for path in iter_files(paths):
        try:
            size = path.stat().st_size
            if size > MAX_INPUT_BYTES:
                raise IngestError(f"{path}: file is {size} bytes, limit is {MAX_INPUT_BYTES}")
            data = path.read_bytes()
            res.blobs.extend(expand(Blob(str(path), data)))
        except IngestError as exc:
            msg = str(exc)
            res.warnings.append(msg if msg.startswith(str(path)) else f"{path}: {msg}")
        except OSError as exc:
            res.warnings.append(f"{path}: {exc.strerror or exc}")
    return res
