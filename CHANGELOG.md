# Changelog

All notable changes to SENTINEL AI are documented here.

## [0.3.1] — Public alpha baseline

- Exclude IPv4 loopback, IPv6 loopback and IPv4-mapped IPv6 loopback from monitoring and ML features.
- Preserve private LAN monitoring.
- Introduce feature-contract versioning so pre-exclusion baseline windows/models cannot silently be reused.
- Add regression coverage for loopback filtering, storage, trust and model compatibility.
- Document current telemetry limits and safe deployment boundaries.

## [0.3.0] — Integrated live monitor

- Add near-real-time Linux socket-table polling.
- Add process metadata enrichment where permissions allow.
- Add rolling per-application feature windows, SQLite history and a local dashboard.
- Add manual destination trust decisions, reviewed-baseline training, model versioning and notifications.

## Earlier ML laboratory

Earlier standalone synthetic ML experiments informed the live model design. They are not packaged as a separate runtime in this release.
