# Threat Model — SENTINEL AI 0.3.1

## Assets

- Local network and process metadata stored in SQLite.
- User-approved trust rules and baseline windows.
- Local trained model artifacts and their manifests.
- Dashboard state-changing operations.
- Integrity and availability of the monitoring process.

## Trust boundaries

1. **Operating system → collector:** the collector trusts the kernel socket table and `psutil` output. A compromised kernel or hostile root user can falsify or suppress telemetry.
2. **Collector → local database:** telemetry is written locally. The data directory should remain owner-only.
3. **Dashboard browser → HTTP server:** the dashboard binds to loopback. State-changing POSTs require a per-run token and loopback client address. Local malware running as the same user may still be able to interact with local resources.
4. **Model files → Python process:** joblib artifacts are pickle-based. Loading an attacker-modified artifact can execute code. Do not import model files from untrusted sources.
5. **User feedback → training data:** approving compromised or suspicious windows can poison the baseline. Review individual observations before approving them.

## Threats considered

- Accidental exposure of the dashboard to a network interface.
- Loopback traffic contaminating the intended external network baseline.
- Baseline contamination through unreviewed observations.
- Accidental disclosure of IP/process history through public Git commits.
- Corrupted or incompatible model artifacts.
- False positives causing alert fatigue.
- False negatives when malicious behavior resembles normal activity.

## Current mitigations

- Dashboard binds to `127.0.0.1` only.
- State-changing dashboard endpoints use a per-run token.
- Data directory and model files use restrictive filesystem permissions where supported.
- Loopback endpoints are filtered before storage and feature generation.
- Private LAN traffic remains visible.
- Only user-approved windows enter normal-baseline training.
- Model artifact checksums and feature-contract version checks are used.
- The application does not block traffic, kill processes, execute observed commands, or delete files.
- The repository ignores local databases, models, logs and exports.

## Known gaps

- No eBPF or Linux Audit process-execution sensor.
- No file-integrity or persistence monitoring.
- No complete attribution for every user's/root-owned socket.
- No DNS query-name collection, Zeek, Suricata or threat-intelligence integration.
- No tamper-resistant protection against a malicious process with the same user privileges or root.
- No guarantee of detecting dormant, fileless, low-and-slow or normal-looking malware.

## Secure deployment guidance

- Run the application as an ordinary user.
- Keep the dashboard bound to loopback; do not port-forward it.
- Keep `~/.local/share/sentinel-ai/` private.
- Never commit databases, model artifacts, exported baseline CSVs, or real telemetry screenshots.
- Use only model artifacts created by your own installation.
- Do not approve all baseline windows in bulk without review.
- Do not use this alpha release as the sole security control on a production or critical system.
