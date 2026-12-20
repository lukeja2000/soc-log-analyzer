#!/usr/bin/env python3
"""SOC-style auth log analyzer.

Parses SSH auth log lines, counts failed/successful logins per IP and
user, and flags IPs that look like brute-force attempts. Optionally
enriches flagged IPs with geolocation from a free REST API
(ip-api.com, no key needed).

Usage:
    python3 log_analyzer.py sample_auth.log
    python3 log_analyzer.py sample_auth.log --threshold 5 --enrich
"""

import argparse
import json
import re
import sys
import urllib.request
from collections import Counter, defaultdict

# Matches: Dec 20 14:03:11 server sshd[1234]: Failed password for root from 203.0.113.7 port 51234 ssh2
# Also handles "Failed password for invalid user admin from ..."
LOG_RE = re.compile(
    r"(?P<result>Failed|Accepted) password for (?:invalid user )?"
    r"(?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)


def parse_log(path):
    """Return (failed_by_ip, success_by_ip, failed_by_user, total_lines)."""
    failed_by_ip = Counter()
    success_by_ip = Counter()
    failed_by_user = Counter()
    total = 0
    with open(path, encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            total += 1
            match = LOG_RE.search(line)
            if not match:
                continue
            if match["result"] == "Failed":
                failed_by_ip[match["ip"]] += 1
                failed_by_user[match["user"]] += 1
            else:
                success_by_ip[match["ip"]] += 1
    return failed_by_ip, success_by_ip, failed_by_user, total


def flag_brute_force(failed_by_ip, success_by_ip, threshold):
    """IPs with >= threshold failures. A success after many failures
    from the same IP is the scariest case, so mark it."""
    flagged = []
    for ip, fails in failed_by_ip.most_common():
        if fails >= threshold:
            flagged.append(
                {"ip": ip, "failed": fails, "succeeded": success_by_ip.get(ip, 0)}
            )
    return flagged


def enrich_ip(ip):
    """Look up country/ISP for an IP via REST. Returns {} if offline."""
    url = f"http://ip-api.com/json/{ip}?fields=status,country,isp"
    try:
        with urllib.request.urlopen(url, timeout=5) as resp:
            data = json.loads(resp.read().decode())
        if data.get("status") == "success":
            return {"country": data.get("country"), "isp": data.get("isp")}
    except Exception:
        pass  # enrichment is best-effort; the report still works offline
    return {}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("logfile", help="path to an SSH auth log")
    parser.add_argument(
        "--threshold", type=int, default=5,
        help="failed logins from one IP before flagging it (default 5)",
    )
    parser.add_argument(
        "--enrich", action="store_true",
        help="look up country/ISP for flagged IPs via REST API",
    )
    args = parser.parse_args(argv)

    try:
        failed_by_ip, success_by_ip, failed_by_user, total = parse_log(args.logfile)
    except FileNotFoundError:
        print(f"error: no such file: {args.logfile}", file=sys.stderr)
        return 1

    flagged = flag_brute_force(failed_by_ip, success_by_ip, args.threshold)

    print(f"Scanned {total} lines from {args.logfile}")
    print(f"Failed logins: {sum(failed_by_ip.values())} "
          f"from {len(failed_by_ip)} IPs | "
          f"Successful: {sum(success_by_ip.values())}")
    print()
    print(f"Flagged IPs (>= {args.threshold} failures):")
    if not flagged:
        print("  none")
    for entry in flagged:
        line = f"  {entry['ip']}: {entry['failed']} failed"
        if entry["succeeded"]:
            line += f", {entry['succeeded']} SUCCEEDED after failures <-- investigate"
        if args.enrich:
            info = enrich_ip(entry["ip"])
            if info:
                line += f"  [{info.get('country')}, {info.get('isp')}]"
        print(line)
    print()
    print("Most-targeted usernames:")
    for user, count in failed_by_user.most_common(5):
        print(f"  {user}: {count}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
