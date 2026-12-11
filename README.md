# SOC Log Toolkit

A lightweight Python CLI for educational SOC triage of Linux authentication logs. Original project: November 2025; proposed maintenance update: December 2026.

## Features

- Parse failed passwords, accepted password/public-key logins, invalid-user records, and sudo events.
- Aggregate events by source IP (or user for local sudo events).
- Flag the first occurrence of a configurable number of failed passwords within a rolling time window per IP.
- Export a plain-text triage report. No external dependencies or network calls.

## Run (Python 3.9+)

```bash
python3 parse_auth_log.py sample_logs/auth.log.sample --year 2025 --threshold 5 --window-seconds 300
python3 -m unittest discover -s tests -v
```

The included sample is synthetic and uses documentation-only IP addresses. The expected alert is 198.51.100.23, with five failures in 59 seconds. Output is saved to `artifacts/sample_report.txt` by default.

## Limitations

This is an offline educational utility, not a production IDS. It supports classic English syslog timestamps within a single calendar year; the year is supplied explicitly. It does not handle year rollover, journal exports, all SSH message variants, distributed attacks, or automatic remediation. Threshold alerts indicate suspicious activity, not a confirmed attack. Review the accompanying playbook before taking action.

## Maintenance update

The December 2026 revision adds rolling-window detection, correct sudo parsing, IPv4/IPv6 validation, CLI options and unit tests. The sample data is synthetic; it is not evidence of a real incident.
