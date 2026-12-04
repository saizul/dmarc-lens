# Contributing to dmarc-lens

Thanks for helping out.

## Development setup

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
ruff check . && ruff format --check . && mypy && pytest
```

All four must pass; CI runs the tests on Python 3.9, 3.11 and 3.13. Tests never touch the network.

## Fixtures

Sample reports live in `tests/fixture-src/` as readable XML. The compressed and email fixtures in `tests/fixtures/` are generated from them:

```bash
python tests/build_fixtures.py
```

Never commit real reports: they contain other people's IP addresses and your mail volume. Use documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and `example.com`.

## Pull requests

- One change per PR, with a test.
- Update `CHANGELOG.md` under *Unreleased*.
- Keep the library dependency-free.
- New sending services: add the IP ranges, DKIM/SPF domain hints, rDNS hints and the fix text, with a link to the provider's documentation in the PR description.

## Good first issues

- Read reports directly from an IMAP folder (opt-in)
- Trend view across weeks (pass rate over time)
- Public Suffix List file support (`--psl path`)
- More sending services (Klaviyo, Customer.io, Freshdesk, Zendesk)
- Markdown output for tickets and pull requests
