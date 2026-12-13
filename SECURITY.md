# Security Policy

## Supported version

The current public alpha line is `0.3.1`. This is a research prototype and does not provide production security guarantees.

## Reporting a vulnerability

Please do not publish exploit details, private telemetry, database files, model artifacts, or sensitive reproduction steps in a public issue.

If GitHub private vulnerability reporting is enabled for this repository, use **Security → Advisories → Report a vulnerability**. Otherwise contact the repository owner privately through the GitHub profile and request a secure reporting channel.

Include the affected version, operating system, impact, and a minimal reproduction where safe. Redact real IPs, usernames, home paths and tokens.

## Security-sensitive design notes

- The dashboard must remain loopback-only.
- The full monitor should run as an ordinary user; do not run the entire application as root.
- Never load joblib model artifacts from untrusted sources.
- Never publish local SQLite databases, exported baseline windows or real event logs.
- No automatic destructive remediation is provided.
