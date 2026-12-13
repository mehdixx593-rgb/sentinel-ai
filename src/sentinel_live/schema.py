"""Feature contract derived only from live socket metadata."""
from __future__ import annotations

import numpy as np
import pandas as pd

FEATURE_CONTRACT_VERSION = 2  # v2 excludes IPv4/IPv6 loopback sockets from all features

FEATURE_COLUMNS = [
    "connection_count",
    "unique_destinations",
    "unique_destination_ports",
    "pending_connections",
    "new_destinations",
    "established_connections",
    "bound_sockets",
    "outbound_connections",
    "inbound_connections",
]


def validate_features(frame: pd.DataFrame) -> pd.DataFrame:
    missing = [c for c in FEATURE_COLUMNS if c not in frame.columns]
    if missing:
        raise ValueError(f"missing feature columns: {', '.join(missing)}")
    clean = frame.loc[:, FEATURE_COLUMNS].apply(pd.to_numeric, errors="raise").astype(float)
    values = clean.to_numpy(dtype=np.float64)
    if not np.isfinite(values).all() or (values < 0).any():
        raise ValueError("features must be finite, non-negative numbers")
    return clean


def transform_features(frame: pd.DataFrame) -> pd.DataFrame:
    clean = validate_features(frame)
    return pd.DataFrame(np.log1p(clean.to_numpy()), columns=FEATURE_COLUMNS, index=frame.index)
