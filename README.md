# SENTINEL AI — Live Linux Security Monitor

<p align="center">
  <img src="assets/sentinel-mark.svg" alt="SENTINEL AI mark" width="112" />
</p>

<p align="center">
  <strong>A local-first Linux network behavior monitor with reviewed-baseline anomaly detection.</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/release-0.3.1--alpha-orange" alt="Alpha release" />
  <img src="https://img.shields.io/badge/platform-Kali%20%7C%20Linux-blue" alt="Linux" />
  <img src="https://img.shields.io/badge/python-3.11%2B-blue" alt="Python 3.11+" />
  <img src="https://img.shields.io/badge/license-MIT-green" alt="MIT license" />
</p>

> **Project status: public alpha / research prototype.** SENTINEL AI 0.3.1 is a working local socket-metadata monitor with a dashboard and an optional anomaly detector trained from manually reviewed baseline windows. It is **not** a complete endpoint detection and response (EDR) product, a packet inspection system, or a guarantee of malware detection. Read the [capabilities and limitations](#what-this-release-can-and-cannot-do) before relying on it.

## Why this project exists

A network monitor that only looks for unfamiliar IP addresses can produce noise and still miss malicious activity. SENTINEL explores a more contextual approach: observe local network socket metadata, associate visible sockets with processes where permissions allow, learn reviewed per-application behavior, and surface deviations with evidence.

The long-term project vision includes host runtime monitoring, process execution events, file integrity and persistence monitoring, network threat intelligence, and richer event correlation. Those future integrations are tracked in the [roadmap](docs/HOST_DETECTION_ROADMAP.md); they are not claimed as implemented in this release.

## Current capabilities

- Polls Linux IPv4/IPv6 TCP and UDP socket metadata every 2 seconds by default.
- Records visible local/remote addresses and ports, protocol, socket state, estimated direction, process name, PID, process start time and executable path where permissions allow.
- Excludes IPv4 loopback (`127.0.0.0/8`), IPv6 loopback (`::1`), and IPv4-mapped IPv6 loopback from monitoring data, event counts, feature windows, training eligibility, and trust decisions. Private LAN addresses remain in scope.
- Builds rolling 60-second behavioral windows every 10 seconds, grouped by process name.
- Persists connection history, destinations, events, trust rules, feature windows and model metadata in local SQLite storage.
- Provides a dashboard bound to `127.0.0.1:8765` by default, with a per-run token for state-changing requests.
- Supports manual process-name-to-IP approve/reject/revoke decisions with expiring approvals.
- Keeps new/unknown public destinations informational by default; unfamiliar does not mean malicious.
- Allows a user to review feature windows. Only explicitly approved windows are eligible for normal-baseline training.
- Trains an Isolation Forest and robust statistical baseline, calibrates thresholds against held-out reviewed baseline windows, stores checksummed model artifacts and supports rollback.
- Sends optional desktop notifications via `notify-send` for configured medium/high findings when a desktop notification session is available.
- Does not kill processes, delete files, block connections, or execute commands from observed traffic.

## What this release can and cannot do

| Area | 0.3.1 alpha behavior |
|---|---|
| Live monitoring | Near-real-time socket-table polling; 2-second default interval |
| Process attribution | Best effort for visible sockets; can be incomplete for other users/root processes |
| Network protocols | IPv4/IPv6 TCP and UDP socket metadata |
| Localhost | Loopback endpoints excluded; private LAN remains monitored |
| ML | Anomaly scoring from reviewed local feature windows when a model has been trained |
| Trust | Manual process-name/IP decisions; not a full reputation engine |
| DNS/domain names | Not collected by this release |
| Per-flow byte counters/durations | Not available from this collector |
| Packet payloads/TLS content | Not captured or decrypted |
| Short-lived connections | May be missed if they begin and end between polling intervals |
| Process execution events | Not monitored yet |
| File integrity/persistence | Not monitored yet |
| Known malware signatures | No YARA integration in this release |
| Threat intelligence | No external reputation integration in this release |
| Automated response | None; no blocking, killing, or deletion |

SENTINEL's anomaly score is **not** a probability of compromise. A baseline-like result does not mean a process is safe. A high anomaly result does not prove malicious intent.

## Architecture

```mermaid
flowchart TD
    A[Linux socket table] --> B[psutil collector]
    B --> C[Loopback exclusion and normalization]
    C --> D[Process metadata enrichment]
    D --> E[Connection and destination history]
    D --> F[Rolling feature windows]
    F --> G{Reviewed model available?}
    G -- No --> H[Learning / heuristic mode]
    G -- Yes --> I[Isolation Forest + robust statistics]
    I --> J[Anomaly evidence]
    H --> K[SQLite store]
    J --> K
    E --> K
    K --> L[Local dashboard]
    K --> M[Optional desktop notifications]
    K --> N[Manual review and baseline training]
    N --> I
```

See [Architecture](docs/ARCHITECTURE.md), [Threat Model](docs/THREAT_MODEL.md), and [Model Card](docs/MODEL_CARD.md).

## Requirements

- Kali Linux or another Linux distribution with `psutil` socket-table support.
- Python 3.11 or newer.
- `python3-venv` (package name may vary by distribution).
- Optional `notify-send` / libnotify for desktop notifications.

The project does not require root for the dashboard, ML engine, SQLite database, or ordinary-user socket collection. Process metadata for sockets owned by other users may be unavailable without additional privileges. Do not run the whole application as root to work around that limitation.

## Install

```bash
unzip sentinel-ai-live-0.3.1-public.zip
cd sentinel-ai-live   # if using the release ZIP; use your clone directory for Git
chmod +x install.sh
./install.sh
```

If you cloned the GitHub repository instead, enter the cloned folder and run the same commands.

The installer creates `.venv`, installs the project and dependencies into it, and initializes the default data directory:

```text
~/.local/share/sentinel-ai/
```

It does not change firewall rules, enable packet capture, install kernel modules, or configure a privileged sensor.

## Run it

Start in the foreground first:

```bash
./bin/sentinel-live monitor
```

Open the dashboard on the same machine:

```text
http://127.0.0.1:8765
```

Stop with `Ctrl+C`. Example options:

```bash
./bin/sentinel-live monitor --poll 2 --window 60 --emit 10 --port 8765
./bin/sentinel-live monitor --no-dashboard
./bin/sentinel-live monitor --no-notifications
./bin/sentinel-live status
./bin/sentinel-live events
```

The dashboard intentionally binds to loopback only. Do not expose it through a reverse proxy or public interface.

## Build a reviewed baseline

A fresh installation does not come with a model trained on your computer. The monitor first collects unreviewed feature windows.

1. Run SENTINEL during representative normal use.
2. Open the dashboard's **Behavior windows** section.
3. Inspect the process name and feature counts. Approve only observations you have independently reviewed as normal. Reject suspicious or uncertain windows.
4. The default training command requires at least 200 approved windows. Applications with enough rows get their own model; otherwise the host model is the fallback.
5. Train:

   ```bash
   ./bin/sentinel-live train --confirm-reviewed --min-rows 200 --target-fpr 0.01
   ```

6. Restart the monitor so it loads the newly trained model.

The `--target-fpr` option controls an empirical calibration quantile over held-out approved baseline windows. It is not a guarantee of a particular real-world false-positive rate. Consecutive rolling windows overlap and are correlated; use longer chronological holdout periods for meaningful evaluation. Do not approve the entire baseline automatically.

## Models and rollback

```bash
./bin/sentinel-live versions
./bin/sentinel-live rollback --version VERSION_ID
```

Restart the monitor after rollback. Model artifacts use `joblib` serialization. Only load model artifacts created by your own trusted SENTINEL installation. Do not load arbitrary model files downloaded from the internet; Python pickle-based formats can execute code when deserialized.

## User-level autostart

After testing foreground mode, move the project to `~/sentinel-ai-live`, then:

```bash
./install-user-service.sh
```

Manage the service:

```bash
systemctl --user status sentinel-ai.service
systemctl --user stop sentinel-ai.service
systemctl --user start sentinel-ai.service
systemctl --user restart sentinel-ai.service
journalctl --user -u sentinel-ai.service -f
```

The service runs as your user, not root. Desktop notifications depend on the user service having access to the graphical session's notification environment.

## Data and privacy

The monitor may store process names, PIDs, executable paths, local/remote IP addresses, ports, protocol/state, timestamps, user trust decisions, and derived behavioral features. This can reveal software use and browsing destinations even though packet payloads are not captured.

- All monitoring history and model artifacts are stored locally by default under `~/.local/share/sentinel-ai/`.
- The data directory is created with owner-only permissions (`0700`); the SQLite database and model artifacts use restrictive permissions where supported.
- Events and unreviewed windows are pruned after 90 days by default; approved baseline windows are retained.
- No telemetry is uploaded by this release.
- Never commit your `sentinel.sqlite3`, model files, exported baseline CSVs, or screenshots containing real IPs/process data to GitHub.

See [Data & Privacy](docs/DATA_AND_PRIVACY.md).

## Development and tests

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
PYTHONPATH=src python -m unittest discover -s tests -v
```

The test suite covers feature-window construction, invalid feature input, model training/save/load/scoring, SQLite review/trust behavior, loopback exclusion and live socket collector output. Tests are not a substitute for testing on the target Kali kernel and desktop session.

## Security

SENTINEL is a monitoring prototype, not an enforcement tool. It intentionally does not automatically block network traffic, terminate processes, delete files, or execute commands. Review the [Threat Model](docs/THREAT_MODEL.md) and [Security Policy](SECURITY.md) before using it.

To report a vulnerability, please do not publish exploit details in a public issue. Follow [SECURITY.md](SECURITY.md).

## Roadmap

- [ ] Host process-execution sensor using a narrowly scoped eBPF/CO-RE or Linux Audit integration.
- [ ] File-integrity and persistence monitoring for selected sensitive locations.
- [ ] Process-to-network correlation with stronger process identity than PID/name alone.
- [ ] Zeek JSON integration for DNS, flow duration and byte counters.
- [ ] Optional Suricata alert ingestion.
- [ ] YARA scanning integration with safe file-handling and explicit scan scope.
- [ ] Domain/ASN/IP intelligence with source provenance and expiry.
- [ ] Host + network event correlation and sequential behavior analysis.
- [ ] Incident export and richer model evaluation on labeled lab traffic.

See [Host Detection Roadmap](docs/HOST_DETECTION_ROADMAP.md).

## Contributing

Issues, design feedback, documentation improvements and tested pull requests are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) and do not submit private telemetry or malware samples containing personal data.

## License

MIT. See [LICENSE](LICENSE).
screetshot
<img width="1866" height="1726" alt="Screenshot From 2026-12-29 09-31-49" src="https://github.com/user-attachments/assets/5675c529-5624-42a3-ac86-d2d2637ecc48" />


## Public release materials

- [GitHub publishing checklist](docs/PUBLISHING.md)
- [GitHub release notes](GITHUB_RELEASE_NOTES.md)
- [LinkedIn launch post draft](LINKEDIN_POST.md)
- [Screenshot safety guide](docs/SCREENSHOT_GUIDE.md)
