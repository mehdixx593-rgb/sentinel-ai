# Host Detection Roadmap

This is the planned next phase. **None of the host execution, file integrity, persistence, YARA, or event-sequence capabilities below are implemented in release 0.3.1.**

## Phase H1 — Process execution telemetry

- Evaluate Linux Audit and eBPF/CO-RE as event sources.
- Capture process start/exec, parent process, UID/GID, executable path, command-line metadata where safe, and process start identity.
- Correlate process identity using boot ID + PID + start time; do not treat PID as globally unique.
- Keep the privileged collector small and separate from the unprivileged dashboard/ML process.
- Validate event-loss behavior and resource overhead.

## Phase H2 — File and persistence monitoring

- Monitor selected sensitive configuration locations rather than recursively watching the entire filesystem by default.
- Detect new executable files, permission changes, and changes to systemd user services, autostart entries, cron configuration and shell startup files.
- Store metadata and hashes; avoid reading file contents unless an explicit scanner action requests it.
- Add allowlisted package-manager and user-approved change context without automatically trusting all installer activity.

## Phase H3 — File intelligence

- Evaluate YARA scanning as an optional, user-controlled integration.
- Record rule-set source, version and retrieval time.
- Treat a rule match as an indicator for investigation, not a complete malware verdict.
- Never execute a file being scanned.

## Phase H4 — Host/network correlation

- Correlate process execution → file creation → persistence change → socket activity using stable process identity and timestamps.
- Preserve event provenance and distinguish observed facts from hypotheses.
- Implement sequence and relationship features only after sufficient labeled lab telemetry exists.

## Phase H5 — Validation

- Use a disposable VM/snapshot and synthetic events.
- Measure event loss, detection latency, false-positive rate, CPU and memory use.
- Test benign development workflows (Python venvs, package installs, browser updates, system updates) to prevent noisy alerts.
- Keep automated response disabled unless separately designed, authorized and tested.
