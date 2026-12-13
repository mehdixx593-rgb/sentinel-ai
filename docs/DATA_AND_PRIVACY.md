# Data and Privacy

SENTINEL is local-first. Release 0.3.1 does not upload telemetry to a cloud service.

## Data collected

Depending on what the operating system exposes to the current user, the application may store:

- Local and remote IP addresses and ports.
- Transport protocol and socket state.
- Estimated connection direction.
- Process name, PID, process start time and executable path.
- First-seen and last-seen timestamps.
- User-created process-name/IP trust decisions and expiration times.
- Derived 60-second behavioral feature windows.
- ML scores, model version references and event summaries.

It does not capture packet payloads, passwords, website page contents, DNS query names or TLS plaintext.

## Why this data is sensitive

IP addresses, timestamps and process names can reveal browsing patterns, software usage, work habits and local network structure. Treat the database and exported CSV files as private security data.

## Storage

Default location:

```text
~/.local/share/sentinel-ai/
```

The directory is created with mode `0700`; database/model files use restrictive permissions where supported. Do not place the directory in a public sync folder or commit it to source control.

## Retention

The monitor prunes regular events and unreviewed feature windows using the configured retention period (90 days by default). Approved baseline windows are retained for model training. Users should periodically review storage and backup requirements.

## Public contribution guidance

Never attach a live SQLite database, model artifact, approved baseline export, home directory path, public IP, private IP, or screenshot containing your real activity to a public issue or pull request. Reproduce issues with synthetic data and redact logs first.
