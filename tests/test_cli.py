from __future__ import annotations

import json
from pathlib import Path

import pytest
from conftest import FIXTURES

from dmarc_lens import __version__
from dmarc_lens.cli import main


def test_text_default(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([str(FIXTURES)]) == 0
    out, err = capsys.readouterr()
    assert "example.com" in out
    assert "warning:" in err and "zip bomb" in err


def test_quiet_hides_warnings(capsys: pytest.CaptureFixture[str]) -> None:
    main([str(FIXTURES), "-q"])
    assert capsys.readouterr().err == ""


def test_json_to_file(tmp_path: Path) -> None:
    out = tmp_path / "r.json"
    assert main([str(FIXTURES), "-q", "-f", "json", "-o", str(out)]) == 0
    assert json.loads(out.read_text())["domains"][0]["domain"] == "example.com"


def test_html_and_csv(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out = tmp_path / "r.html"
    assert main([str(FIXTURES), "-q", "--format", "html", "-o", str(out)]) == 0
    assert out.read_text().startswith("<!DOCTYPE html>")
    assert main([str(FIXTURES), "-q", "-f", "csv"]) == 0
    assert capsys.readouterr().out.startswith("policy_domain,header_from")


def test_fail_on_suspicious() -> None:
    assert main([str(FIXTURES), "-q", "--fail-on-suspicious"]) == 1
    assert main([str(FIXTURES), "-q", "--fail-on-suspicious", "-d", "shop.example.co.uk"]) == 0


def test_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main([str(tmp_path / "nope")]) == 2
    assert main([str(FIXTURES / "bad")]) == 2
    assert "no DMARC aggregate reports" in capsys.readouterr().err
    assert main([str(FIXTURES), "--sender", "bad"]) == 2


def test_sender_option(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([str(FIXTURES), "-q", "--sender", "Tor box=185.220.101.0/24"]) == 0
    out = capsys.readouterr().out
    assert "Tor box" in out


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        main(["--version"])
    assert __version__ in capsys.readouterr().out
