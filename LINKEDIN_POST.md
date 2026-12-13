# LinkedIn launch post

I've been building **SENTINEL AI**, a local-first Linux security monitoring project, as part of my cybersecurity and machine-learning learning journey.

The first public alpha focuses on a specific problem: how can a personal Linux machine learn its own network behavior and help surface meaningful deviations without alerting on every ordinary connection?

The current release includes:

- Near-real-time Linux TCP/UDP socket metadata monitoring.
- Best-effort association of visible connections with processes.
- Explicit exclusion of localhost traffic while retaining private LAN monitoring.
- Rolling behavioral feature windows.
- An Isolation Forest model combined with robust statistical anomaly detection.
- A review-first baseline workflow to reduce the risk of teaching suspicious behavior as normal.
- Local SQLite history, a localhost dashboard, model versioning and rollback.

This is **an early research prototype, not a production EDR or a guarantee of malware detection**. It does not yet monitor process execution, file changes, persistence mechanisms, DNS query names or packet payloads. Those are documented future milestones, and I am deliberately separating implemented features from planned work.

My next focus is host runtime detection: process execution telemetry, parent-child process relationships, selected file-integrity events and correlation between host and network behavior.

I'm publishing the code so other learners and defensive security developers can inspect the architecture, reproduce the tests, challenge the design and contribute ideas.

GitHub: [ADD YOUR PUBLIC REPOSITORY LINK]

#CyberSecurity #Linux #KaliLinux #MachineLearning #Python #NetworkSecurity #ThreatDetection #OpenSource #BlueTeam
