# Architecture — SENTINEL AI 0.3.1

## Scope of this document

This document describes the implementation that exists in release 0.3.1. Host process-execution sensors, filesystem integrity monitoring, DNS sensors, Zeek/Suricata integrations, and threat-intelligence services are future roadmap items, not part of the current runtime.

## Runtime components

1. **Socket collector (`collector.py`)** — calls `psutil.net_connections(kind="inet")` to poll the operating system's visible IPv4/IPv6 Internet sockets.
2. **Address policy (`addressing.py`)** — excludes loopback endpoint rows. Private, link-local and multicast addresses are retained and classified separately.
3. **Process enrichment (`collector.py`)** — resolves PID, process name, process start time and executable path on a best-effort basis. Permission restrictions can produce incomplete attribution.
4. **Monitor (`monitor.py`)** — polls, identifies newly seen socket keys, updates destination/connection history, applies manually configured process/IP trust rules, builds rolling windows, runs heuristics and invokes available ML models.
5. **Feature windows (`feature_windows.py`, `schema.py`)** — aggregates nine non-payload socket metadata features over a default 60-second window, emitting windows every 10 seconds.
6. **Store (`store.py`)** — persists events, connections, destinations, trust decisions, feature windows and runtime/model metadata in SQLite.
7. **Detector (`detector.py`)** — trains an Isolation Forest and a robust statistical baseline from explicitly approved windows; calibrates thresholds against a chronological holdout; scores new feature windows.
8. **Dashboard (`dashboard.py`)** — serves a local-only dashboard and JSON endpoints from `127.0.0.1` with per-run token protection for state-changing requests.
9. **CLI (`cli.py`)** — initializes the store, runs the monitor, trains models, lists model versions, rolls back, and exports approved windows.

## Data flow

```mermaid
flowchart TD
  A[Linux socket table] --> B[psutil collector]
  B --> C[Loopback filtering]
  C --> D[Process metadata enrichment]
  D --> E[Connection and destination state]
  D --> F[Rolling feature windows]
  F --> G{Compatible model loaded?}
  G -- No --> H[Learning and heuristic mode]
  G -- Yes --> I[Isolation Forest + robust statistics]
  H --> J[SQLite]
  I --> K[Anomaly evidence]
  K --> J
  E --> J
  J --> L[Local dashboard]
  J --> M[Optional notify-send]
  J --> N[Manual review]
  N --> O[Approved baseline training]
  O --> I
```

## Feature contract

The current version-2 feature contract contains:

- `connection_count`
- `unique_destinations`
- `unique_destination_ports`
- `pending_connections`
- `new_destinations`
- `established_connections`
- `bound_sockets`
- `outbound_connections`
- `inbound_connections`

Features are derived from socket-table observations only. The collector does not provide per-flow byte counters, DNS query names, full packet payloads, or TLS content; these are not fabricated or inferred into the current feature matrix.

## Model lifecycle

- Training requires explicit user confirmation and at least the configured number of approved windows.
- A host-wide fallback model is trained from all approved rows; per-process-name models are added when enough rows exist.
- The newest chronological portion of the approved data is held out for empirical threshold calibration.
- Isolation Forest uses 300 trees. A robust median/IQR-derived deviation detector runs alongside it.
- The ensemble compares normalized scores with a threshold calibrated on the held-out baseline subset.
- The trained bundle is saved locally with a manifest and SHA-256 checksum. A version pointer selects the active model.
- Rollback is allowed only to a compatible model version.

The calibration split contains approved baseline observations, not a labeled attack test set. It does not establish real-world attack recall or false-positive guarantees. Rolling windows overlap, so adjacent examples are correlated.

## Trust and classification boundaries

A manually approved process-name/IP rule is a local user preference with an expiration. It is not a reputation verdict. Unknown destinations remain unknown. The anomaly detector measures deviation from reviewed behavior; it does not estimate probability of compromise or determine malicious intent.

## Privilege boundary

The current monitor runs as the invoking user. It does not install a privileged system-wide agent. This reduces risk but means socket and process attribution can be incomplete for sockets owned by other users or root. The future host sensor must be separate, narrowly scoped, authenticated to the unprivileged core, and unable to accept arbitrary commands from it.
