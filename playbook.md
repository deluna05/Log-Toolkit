# SOC Triage Playbook — Linux auth.log (short version)

## 1) Initial checks
- Identify event type (Failed / Accepted / Invalid user / sudo).
- Extract source IP, user, timestamp.

## 2) Triage logic
- If `Failed password` from same IP > 5 within 5 minutes → mark as **possible brute-force**.
- If `Accepted password` from external IP → check whether account is expected (service account?).
- If `Invalid user` → suspicious (automated scanning) — block or monitor.
- `sudo` by unusual user or at odd hours → investigate.

## 3) Enrichment
- GeoIP lookup of IP
- Check recent alerts in SIEM for same IP
- Reverse DNS, WHOIS, passive DNS (if available)

## 4) Suggested actions
- If brute-force: rate-limit or block IP with firewall, create detection rule.
- If suspicious accepted login: reset credentials if needed, follow incident response.
- Document all findings in a short report: what, when, who, suggested next steps.