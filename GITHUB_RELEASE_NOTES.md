# SENTINEL AI 0.3.1 — Public Alpha

SENTINEL AI is a local-first Linux network behavior monitoring research project. This release provides near-real-time socket metadata polling, best-effort process attribution, localhost exclusion, rolling behavioral features, a local dashboard, SQLite history, manually reviewed baseline training, Isolation Forest + robust statistical anomaly detection, model versioning, rollback and optional desktop notifications.

## Important limitations

This is not a complete EDR or production IDS. It does not yet capture DNS query names, packet payloads, per-flow bytes, process execution events, file integrity changes, persistence changes, or threat intelligence. Process attribution is best effort. Unknown destinations are not automatically malicious. The anomaly score is not a probability of compromise. No automatic blocking or remediation is performed.

## Install

See `README.md` for Kali/Linux installation, model baseline review, testing and privacy guidance.

## Validation

The repository includes unit tests for feature windows, model lifecycle, storage/review behavior, loopback exclusion and live collector output. CI results are the authoritative run for the published commit.
