# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-05

### Added

- Ingest `.xml`, `.xml.gz`, `.zip`, `.eml` and `.mbox` files and folders, detected by content
- RFC 7489 and DMARCbis aggregate report parser tolerant of reporter quirks, with duplicate report detection
- Safe parsing: DOCTYPE/ENTITY declarations refused, decompression and nesting caps
- Relaxed and strict SPF/DKIM alignment computed from the published policy
- Offline identification of 12 major sending services, `--sender` for your own ranges and opt-in `--resolve`
- Source classification (legit-aligned, legit-misconfigured, forwarding, suspicious) with concrete fixes
- Policy readiness verdict with estimated loss of legitimate mail
- Text, JSON, CSV and self-contained HTML output; `--fail-on-suspicious` exit code
