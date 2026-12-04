# dmarc-lens

[![CI](https://github.com/saizul/dmarc-lens/actions/workflows/ci.yml/badge.svg)](https://github.com/saizul/dmarc-lens/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/saizul/dmarc-lens?sort=semver)](https://github.com/saizul/dmarc-lens/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Stars](https://img.shields.io/github/stars/saizul/dmarc-lens?style=social)](https://github.com/saizul/dmarc-lens/stargazers)

**Turn the DMARC report emails nobody reads into a plain answer: who sends mail as your domain, what is misconfigured, how to fix it, and whether it is safe to move to `p=quarantine` or `p=reject`.**

## Why

Since Google and Yahoo made DMARC mandatory for bulk senders, almost every domain publishes `rua=mailto:...` and then receives a daily pile of zipped XML files from Google, Microsoft, Yahoo and others. Most people never open them, so they stay at `p=none` forever, which means anyone can still spoof the domain. Hosted DMARC dashboards solve this but want your mail data and a monthly fee.

`dmarc-lens` runs on your machine, needs no account and no dependencies, and reads the reports straight from the attachments or a whole mailbox export.

## Features

- **Reads everything reporters send**: `.xml`, `.xml.gz`, `.zip`, `.eml` (attachments extracted) and `.mbox` exports, single files or whole folders. Formats are detected by content, not file name.
- **RFC 7489 and DMARCbis** schemas, including reporter quirks: XML namespaces, upper-case values, padded IDs, trailing dots, missing optional fields. Duplicate reports (same reporter and report ID) are counted once.
- **Computes alignment itself** from `adkim` and `aspf` (relaxed or strict) instead of trusting each reporter's summary, using organizational domains (`shop.example.co.uk` aligns with `example.co.uk`, not with `co.uk`).
- **Identifies sending services offline**: Google Workspace, Microsoft 365, Amazon SES, SendGrid, Mailgun, Mailchimp/Mandrill, Brevo, Zoho, Postmark, SparkPost, HubSpot and Salesforce, by IP range, DKIM domain, SPF/envelope domain and (with `--resolve`) reverse DNS. Add your own servers with `--sender "Office=203.0.113.0/24"`.
- **Classifies every source** as legit-aligned, legit-misconfigured, forwarding or suspicious, and prints the exact DNS or console change that fixes each misconfigured service.
- **Policy readiness verdict**: is it safe to go from `none` to `quarantine`, or `quarantine` to `reject`, and what percentage of legitimate mail would be affected.
- **Four outputs**: terminal summary, JSON, CSV (one row per report record, safe against spreadsheet formula injection) and a single-file HTML report with inline SVG charts, no external assets and a strict Content Security Policy.
- **Safe by default**: XML with a `DOCTYPE` or `ENTITY` declaration is refused (no XXE, no billion laughs), gzip and zip output is capped at 50 MB per report, nesting depth is limited, and nothing touches the network unless you pass `--resolve`.

## Quick start

```bash
pip install git+https://github.com/saizul/dmarc-lens@v0.1.0

# a folder of downloaded attachments
dmarc-lens ~/Downloads/dmarc/

# a mailbox export (Gmail Takeout, Thunderbird, mutt ...)
dmarc-lens dmarc-reports.mbox --format html -o dmarc.html

# spreadsheet of every record, or JSON for your own tooling
dmarc-lens reports/ --format csv > dmarc.csv
dmarc-lens reports/ --format json | jq '.domains[].verdict'

# cron or CI: exit 1 when spoofing shows up
dmarc-lens reports/ --fail-on-suspicious -q > /dev/null || echo "spoofing detected"
```

Try it on the bundled samples: `dmarc-lens tests/fixtures`.

## Sample output

```text
== example.com  (p=none sp=none adkim=r aspf=r)
   1,315 messages, 2 reports from 2 reporters, 2026-11-20 to 2026-11-27
   DMARC pass 94.1%   SPF aligned 91.3%   DKIM aligned 94.1%

   legit-aligned            1,230   93.5%  authorised and passing DMARC
   legit-misconfigured         40    3.0%  a known service sending for you that fails alignment
   forwarding                  13    1.0%  forwarded or mailing-list copies of your own mail
   suspicious                  32    2.4%  unknown source failing DMARC (possible spoofing)

   Verdict: NOT-READY. Not yet: p=quarantine would affect about 3.5% of legitimate mail (threshold 2%). Apply the fixes below and re-check.

   Fixes:
   - SendGrid (Twilio): Complete SendGrid Domain Authentication and publish the s1._domainkey and s2._domainkey CNAME records.
   - SendGrid (Twilio): Complete SendGrid Domain Authentication: the em<number> CNAME makes the return path your subdomain, so SPF aligns.

   Sources needing attention:
   ip                                        messages  class                service / rdns
   185.220.101.7                                   32  suspicious           -
   167.89.12.5                                     40  legit-misconfigured  SendGrid (Twilio)
   192.0.2.25                                       8  forwarding           -
   198.51.100.77                                    5  forwarding           -

   Authorised senders:
   - Google Workspace / Gmail: 930
   - Microsoft 365 / Exchange Online: 300

(1 duplicate reports skipped)
```

## How sources are classified

| Class | Meaning | What to do |
| --- | --- | --- |
| `legit-aligned` | Passes DMARC: SPF or DKIM passed for a domain aligned with the visible From domain. | Nothing. These are listed under *Authorised senders*. |
| `legit-misconfigured` | A recognised service (or one of your `--sender` ranges) sends as your domain but fails alignment, or passes only relaxed alignment while your policy is strict. | Apply the fix printed for that service: usually publish its DKIM records (CNAME or TXT) and, where possible, a custom return-path so SPF aligns. Until fixed, this mail would be lost under quarantine or reject. |
| `forwarding` | Your own mail re-sent by someone else: DKIM for your domain passed but SPF did not (a plain forwarder), the reporter flagged it as forwarded or mailing list, or your DKIM signature is present but broke in transit. | Usually nothing you can fix on your side. Make sure every service signs with DKIM, since DKIM survives forwarding and SPF does not. Failing forwarded mail counts towards the readiness loss. |
| `suspicious` | An unrecognised source that fails DMARC and carries no signature from your domain. Most often spoofing or phishing. | If you recognise the IP (an office server, a website contact form, a CRM), add it with `--sender NAME=CIDR`, then authorise it in SPF and sign with DKIM. Otherwise this is exactly what `p=reject` blocks. |

A known service that fails alignment is nearly always your own account on that platform, but it can be someone else's account on the same shared infrastructure. Check the DKIM `d=` domain in the CSV if in doubt.

## The readiness verdict

For each domain the latest published policy is compared with the next step (`none` to `quarantine`, `quarantine` to `reject`):

- **legitimate mail** = legit-aligned + legit-misconfigured + forwarding
- **loss** = legitimate messages that currently fail DMARC, as a percentage of legitimate mail
- **READY** when the loss is at or below `--max-loss` (default 2%). For quarantine it suggests ramping with `pct=25`, then 50 and 100.
- **NOT-READY** when the loss is higher; the fixes are listed underneath.
- **NEED-MORE-DATA** with fewer than `--min-messages` (100) messages or less than `--min-days` (7) days of reports.
- **AT-REJECT** when you are already at `p=reject` (with a note if `pct` is below 100).

## Options

```text
dmarc-lens PATH [PATH ...]
  -f, --format text|json|csv|html   output format (default text)
  -o, --output FILE                 write to a file
  -d, --domain DOMAIN               only this policy domain (repeatable)
  --sender NAME=CIDR                declare your own sending servers (repeatable)
  --resolve                         reverse-DNS source IPs (uses the network)
  --max-loss PCT                    readiness threshold, default 2
  --min-messages N / --min-days N   minimum data before a verdict, default 100 / 7
  --top N                           sources listed per domain in text output
  --fail-on-suspicious              exit 1 when suspicious volume is present
  -q, --quiet                       hide per-file warnings
```

Exit codes: `0` success, `1` suspicious mail found with `--fail-on-suspicious`, `2` no reports or bad arguments.

## Python API

```python
from dmarc_lens import analyze, load

reports, warnings = load(["reports/"])
result = analyze(reports, max_loss=1.0)
for d in result.domains:
    print(d.domain, d.verdict.status, d.by_class)
```

## FAQ

**Where do I get the reports?** Add `rua=mailto:dmarc@yourdomain` to your `_dmarc` TXT record, then save the attachments, or export the mailbox folder as `.mbox`.

**Why do my numbers differ from the reporter's `policy_evaluated`?** `dmarc-lens` recomputes alignment from the raw SPF and DKIM results; the reporter's own pass rate is kept as `reporter_pass_pct` in JSON.

**Are the IP ranges complete?** They are hints for the major providers and can drift; DKIM domain and reverse DNS matching cover what the ranges miss. Pull requests with updated ranges are welcome.

**Does it handle forensic (RUF) reports?** No, only aggregate reports.

## Install

```bash
pip install git+https://github.com/saizul/dmarc-lens@v0.1.0
```

Python 3.9+, no runtime dependencies. Wheels and an sdist are attached to each [GitHub release](https://github.com/saizul/dmarc-lens/releases).

## Roadmap and good first issues

- Read reports directly from an IMAP folder (opt-in)
- Trend view across weeks (pass rate over time)
- Public Suffix List file support (`--psl path`)
- More sending services (Klaviyo, Customer.io, Freshdesk, Zendesk)
- Markdown output for tickets and pull requests

## Contributing

Issues and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md). Security reports: [SECURITY.md](SECURITY.md).

## License

MIT, Saizul Amin.
