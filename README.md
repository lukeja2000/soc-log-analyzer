# SSH Auth Log Analyzer — Python

A small SOC-style triage tool: it parses SSH authentication logs,
counts failed and successful logins per IP and username, and flags
IPs that look like brute-force attempts — especially any IP that
eventually *succeeded* after a run of failures.

## Run it

```bash
python3 log_analyzer.py sample_auth.log
python3 log_analyzer.py sample_auth.log --threshold 3 --enrich
python3 -m unittest test_log_analyzer.py
```

`--enrich` looks up country/ISP for flagged IPs through the free
ip-api.com REST API (no key needed) and degrades gracefully offline.
No third-party packages — standard library only (`re`, `collections`,
`argparse`, `urllib`).

## Sample output

```
Scanned 18 lines from sample_auth.log
Failed logins: 14 from 3 IPs | Successful: 3

Flagged IPs (>= 5 failures):
  203.0.113.7: 6 failed, 1 SUCCEEDED after failures <-- investigate
  203.0.113.99: 6 failed

Most-targeted usernames:
  root: 4
  admin: 2
  luke: 2
  oracle: 2
  postgres: 2
```

## How it works

- One regex handles both `Failed password for <user>` and
  `Failed password for invalid user <user>` lines.
- `collections.Counter` tallies failures per IP and per username;
  successful logins are tallied separately so a success-after-failures
  pattern stands out — that's the case a SOC analyst escalates first.
- Threshold is configurable; enrichment is a best-effort REST call
  wrapped so network failure never breaks the report.

## What I learned

Parsing real log formats with regex, why "success after many failures"
matters more than raw failure counts, and consuming a REST API with
only the standard library.
