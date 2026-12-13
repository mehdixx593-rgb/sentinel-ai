# Model Card — SENTINEL AI 0.3.1

## Model purpose

Detect deviations from a user's manually reviewed local socket-metadata behavior. The model is an anomaly detector for a research prototype; it is not a malware classifier and does not output a calibrated probability of compromise.

## Model components

- **Isolation Forest:** 300 randomized trees (`n_estimators=300`) trained on transformed normal-baseline features.
- **Robust statistical detector:** median and IQR-derived scale per feature, with standard-deviation fallback and a minimum scale.
- **Ensemble:** maximum of normalized Isolation Forest and robust-statistical scores, compared with a threshold calibrated from held-out approved baseline windows.
- **Feature transform:** `log1p` applied to non-negative numeric socket features.

## Training data

Training data comes only from local feature windows that the user explicitly marks `APPROVED_NORMAL`. The release does not ship a model trained on the user's computer and does not silently promote new windows into the baseline.

The minimum row requirement is configurable (default command uses 200). A host model is trained from all approved rows. Per-process-name models are trained when that name has at least the configured minimum.

## Intended use

- Local experimentation on a Linux workstation.
- Learning how feature engineering and anomaly detection can be applied to network socket metadata.
- Surfacing deviations for human investigation.

## Out-of-scope use

- Autonomous malware verdicts.
- Blocking, quarantining, deleting or terminating anything.
- Enterprise compliance or production security guarantees.
- Detecting all attacks, zero-days, fileless malware, malicious scripts or dormant malware.
- Making decisions based on encrypted traffic content.

## Features

The model uses nine aggregate features: connection count, unique destinations, unique destination ports, pending connections, new destinations, established connections, bound sockets, outbound connections and inbound connections. Loopback sockets are excluded from collection and the current feature contract.

## Evaluation and limitations

The release test suite validates code behavior, feature construction, model training/loading/scoring, storage/review and loopback exclusion. Passing unit tests does not measure security detection performance. No representative labeled real-world attack dataset is included, and no production precision/recall claim is made.

Calibration estimates a threshold from held-out reviewed-normal windows. A requested calibration FPR is an empirical target on that baseline split, not a guarantee on future traffic. The baseline may be biased, incomplete, contaminated by an unnoticed compromise, or unrepresentative of future workload. Overlapping windows are statistically dependent.

## Risks and mitigations

- **Baseline poisoning:** only explicit user-approved windows can enter training; users are warned not to approve blindly.
- **False positives:** anomaly scores are presented as deviations, not proof of malicious behavior.
- **False negatives:** normal-looking or low-and-slow malware may not be detected by these features.
- **Process-name collisions:** models are grouped by process name, not a cryptographically verified application identity.
- **Serialization risk:** model artifacts use joblib/pickle; only load artifacts produced by a trusted local SENTINEL installation.
- **Telemetry visibility:** process attribution is best effort and may be incomplete without elevated visibility.

## Ethical and safety considerations

SENTINEL is designed for local defensive monitoring. It does not automatically execute remediation actions. Review findings before taking action, and test only on systems you own or are authorized to monitor.
