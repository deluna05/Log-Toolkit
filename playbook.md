# SOC triage playbook

1. Confirm the log source, time range, year and relevant account/IP.
2. Review failed logins grouped by source; default rule: at least five within 300 seconds.
3. Correlate with accepted logins, invalid-user events, authorized administrative activity and other telemetry. A threshold crossing is not proof of compromise.
4. If warranted, escalate according to the organization's incident response policy. Do not automatically block an address based on this report alone.
5. Record the evidence, limitations, decision and next steps.
