#!/usr/bin/env python3
"""
parse_auth_log.py
Simple auth.log parser for SOC triage (failed/accepted/sudo/invalid user).
Usage: python parse_auth_log.py path/to/auth.log
Outputs a short report to artifacts/sample_report.txt
"""

import sys
import re
from collections import defaultdict, Counter
from datetime import datetime
from dateutil import parser as dtparser
import os

LOG_PATTERNS = {
    "failed": re.compile(r'Failed password for (invalid user )?(?P<user>\S+) from (?P<ip>\S+)'),
    "accepted": re.compile(r'Accepted password for (?P<user>\S+) from (?P<ip>\S+)'),
    "invalid_user": re.compile(r'Invalid user (?P<user>\S+) from (?P<ip>\S+)'),
    "sudo": re.compile(r'sudo: (?P<user>\S+):'),
}

def parse_file(path):
    stats = {
        "failed": defaultdict(list),
        "accepted": defaultdict(list),
        "invalid_user": defaultdict(list),
        "sudo": defaultdict(list),
    }
    with open(path, "r", errors="ignore") as f:
        for line in f:
            for k, pat in LOG_PATTERNS.items():
                m = pat.search(line)
                if m:
                    ip = m.groupdict().get("ip", "<local>")
                    user = m.groupdict().get("user", "unknown")
                    stats[k][ip].append({"line": line.strip(), "user": user})
    return stats

def build_report(stats, outpath, brute_threshold=5):
    lines = []
    lines.append("SOC-Log-Toolkit Report")
    lines.append(f"Generated: {datetime.utcnow().isoformat()}Z\n")
    # Failed attempts
    lines.append("1) Failed password attempts (top sources):")
    failed_counts = {ip: len(v) for ip, v in stats["failed"].items()}
    for ip, cnt in sorted(failed_counts.items(), key=lambda x: x[1], reverse=True)[:20]:
        lines.append(f"- {ip}: {cnt} failed attempts")
    # Brute force detection
    lines.append("\n2) Potential brute-force detections (threshold > {}):".format(brute_threshold))
    for ip, cnt in sorted(failed_counts.items(), key=lambda x: x[1], reverse=True):
        if cnt > brute_threshold:
            lines.append(f"- {ip}: {cnt} failed attempts -> recommended: block temporarily, further investigation")
    # Accepted
    lines.append("\n3) Accepted logins (top sources):")
    accepted_counts = {ip: len(v) for ip, v in stats["accepted"].items()}
    for ip, cnt in sorted(accepted_counts.items(), key=lambda x: x[1], reverse=True)[:20]:
        lines.append(f"- {ip}: {cnt} accepted logins")
    # Invalid users
    lines.append("\n4) Invalid user attempts:")
    inv_counts = {ip: len(v) for ip, v in stats["invalid_user"].items()}
    for ip, cnt in sorted(inv_counts.items(), key=lambda x: x[1], reverse=True)[:20]:
        lines.append(f"- {ip}: {cnt} invalid user attempts")
    # Sudo usage
    lines.append("\n5) Sudo events (top sources/users):")
    sudo_users = Counter()
    for ip, arr in stats["sudo"].items():
        for e in arr:
            sudo_users[e["user"]] += 1
    for user, cnt in sudo_users.most_common(20):
        lines.append(f"- {user}: {cnt} sudo lines")
    # Save
    os.makedirs(os.path.dirname(outpath), exist_ok=True)
    with open(outpath, "w") as f:
        f.write("\n".join(lines))
    print(f"Report written to {outpath}")

def main():
    if len(sys.argv) < 2:
        print("Usage: python parse_auth_log.py path/to/auth.log")
        sys.exit(1)
    path = sys.argv[1]
    stats = parse_file(path)
    build_report(stats, "artifacts/sample_report.txt")

if __name__ == "__main__":
    main()