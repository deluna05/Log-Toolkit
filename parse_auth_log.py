#!/usr/bin/env python3
"""Analyze Linux SSH authentication logs; no external dependencies."""
import argparse
import re
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta
from pathlib import Path
import ipaddress

PATTERNS = {
    'failed': re.compile(r'Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)'),
    'accepted': re.compile(r'Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\S+)'),
    'invalid_user': re.compile(r'Invalid user (?P<user>\S+) from (?P<ip>\S+)', re.I),
    'sudo': re.compile(r'sudo:\s*(?P<user>[^\s:]+)\s*:'),
}
STAMP = re.compile(r'^([A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})')

def parse(lines, year):
    events, skipped = [], 0
    for line in lines:
        for kind, pattern in PATTERNS.items():
            match = pattern.search(line)
            if not match:
                continue
            stamp = STAMP.match(line)
            try:
                if not stamp:
                    raise ValueError('missing timestamp')
                when = datetime.strptime(f'{year} {stamp.group(1)}', '%Y %b %d %H:%M:%S')
                ip = match.groupdict().get('ip')
                if ip:
                    ip = str(ipaddress.ip_address(ip))
            except ValueError:
                skipped += 1
                break
            events.append((when, kind, match['user'], ip))
            break
    return sorted(events), skipped

def detect(events, threshold=5, window_seconds=300):
    """Return first threshold crossing per source (inclusive threshold/window)."""
    queues, alerts = defaultdict(deque), {}
    span = timedelta(seconds=window_seconds)
    for when, kind, user, ip in events:
        if kind != 'failed':
            continue
        queue = queues[ip]
        while queue and when - queue[0][0] > span:
            queue.popleft()
        queue.append((when, user))
        if len(queue) >= threshold and ip not in alerts:
            alerts[ip] = (queue[0][0], when, len(queue), sorted({u for _, u in queue}))
    return alerts

def report(events, skipped, threshold, window_seconds):
    lines = ['SOC Log Toolkit — authentication triage', f'Parsed events: {len(events)}; malformed matched lines: {skipped}', f'Rule: >= {threshold} failed passwords from one IP within {window_seconds} seconds.', '']
    for kind in PATTERNS:
        lines.append(f'{kind}:')
        counts = Counter(ip if ip else user for _, k, user, ip in events if k == kind)
        lines.extend(f'  {key}: {count}' for key, count in counts.most_common())
        if not counts:
            lines.append('  None')
    lines.append('\nPotential brute-force activity (first crossing per IP):')
    alerts = detect(events, threshold, window_seconds)
    for ip, (start, end, count, users) in sorted(alerts.items()):
        lines.append(f'  {ip}: {count} failed attempts, {start.isoformat()} to {end.isoformat()}, users: {", ".join(users)}')
    if not alerts:
        lines.append('  None')
    lines.append('\nAlerts are heuristics, not proof of compromise. Correlate with accepted logins and investigate before remediation.')
    return '\n'.join(lines) + '\n'

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('log', type=Path)
    p.add_argument('--year', type=int, required=True, help='Year of the syslog records (assumes one calendar year)')
    p.add_argument('--threshold', type=int, default=5)
    p.add_argument('--window-seconds', type=int, default=300)
    p.add_argument('--output', type=Path, default=Path('artifacts/sample_report.txt'))
    a = p.parse_args()
    if a.threshold < 1 or a.window_seconds < 1 or not 1 <= a.year <= 9999:
        p.error('threshold and window must be positive; year must be valid')
    with a.log.open(encoding='utf-8', errors='replace') as f:
        events, skipped = parse(f, a.year)
    a.output.parent.mkdir(parents=True, exist_ok=True)
    a.output.write_text(report(events, skipped, a.threshold, a.window_seconds), encoding='utf-8')
    print(f'Report written to {a.output}')

if __name__ == '__main__':
    main()
