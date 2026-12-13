"""Live ML training and inference on user-reviewed socket feature windows."""
from __future__ import annotations

import hashlib
import json
import os
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

from .schema import FEATURE_COLUMNS, FEATURE_CONTRACT_VERSION, transform_features, validate_features


@dataclass
class LiveModel:
    application: str
    forest: IsolationForest
    median: np.ndarray
    scale: np.ndarray
    isolation_threshold: float
    statistical_threshold: float
    ensemble_threshold: float
    fit_rows: int
    calibration_rows: int

    @classmethod
    def fit(cls, application: str, frame: pd.DataFrame, target_fpr: float = 0.01, seed: int = 42) -> "LiveModel":
        if len(frame) < 100:
            raise ValueError(f"{application}: at least 100 approved windows are required")
        raw = validate_features(frame)
        x = transform_features(raw)
        # Rows are read chronologically from SQLite. Hold out the newest portion
        # for calibration rather than randomly mixing overlapping adjacent windows.
        n_cal = max(30, int(len(x) * 0.2))
        fit = x.iloc[:-n_cal]
        cal = x.iloc[-n_cal:]
        forest = IsolationForest(n_estimators=300, contamination="auto", random_state=seed, n_jobs=-1)
        forest.fit(fit)
        vals = fit.to_numpy(dtype=float)
        median = np.median(vals, axis=0)
        q25, q75 = np.quantile(vals, [0.25, 0.75], axis=0)
        scales = (q75 - q25) / 1.349
        std = np.std(vals, axis=0, ddof=1)
        scales = np.where(scales > 1e-6, scales, std)
        scales = np.maximum(scales, 0.05)

        iso_cal = -forest.score_samples(cal)
        z_cal = np.max(np.abs((cal.to_numpy(dtype=float) - median) / scales), axis=1)
        quantile = 1.0 - target_fpr
        iso_threshold = float(np.quantile(iso_cal, quantile, method="higher"))
        stat_threshold = float(np.quantile(z_cal, quantile, method="higher"))
        fused = np.maximum(iso_cal / max(iso_threshold, 1e-12), z_cal / max(stat_threshold, 1e-12))
        ensemble_threshold = float(np.quantile(fused, quantile, method="higher"))
        return cls(application, forest, median, scales, iso_threshold, stat_threshold,
                   ensemble_threshold, len(fit), len(cal))

    def score(self, features: dict[str, float]) -> dict[str, Any]:
        raw = pd.DataFrame([features], columns=FEATURE_COLUMNS)
        x = transform_features(raw)
        iso = float(-self.forest.score_samples(x)[0])
        values = x.to_numpy(dtype=float)[0]
        z = np.abs((values - self.median) / self.scale)
        stat = float(np.max(z))
        fused = max(iso / max(self.isolation_threshold, 1e-12),
                    stat / max(self.statistical_threshold, 1e-12))
        anomaly = fused > self.ensemble_threshold
        order = np.argsort(z)[::-1][:3]
        reasons = [{"feature": FEATURE_COLUMNS[i], "observed": float(features[FEATURE_COLUMNS[i]]),
                    "robust_z": float(z[i])} for i in order if z[i] >= 2.0]
        return {
            "application": self.application,
            "isolation_score": iso,
            "statistical_score": stat,
            "ensemble_score": float(fused),
            "isolation_flag": iso > self.isolation_threshold,
            "statistical_flag": stat > self.statistical_threshold,
            "anomaly": bool(anomaly),
            "classification": "ANOMALOUS" if anomaly else "BASELINE_LIKE",
            "reasons": reasons,
        }


def _sha(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def train_live(rows: list[dict[str, Any]], model_dir: Path, *, min_rows: int = 200, target_fpr: float = 0.01) -> dict[str, Any]:
    if len(rows) < min_rows:
        raise ValueError(f"only {len(rows)} approved windows; need at least {min_rows}")
    frame = pd.DataFrame(rows)
    if "application" not in frame:
        raise ValueError("approved rows are missing application names")
    models: dict[str, LiveModel] = {}
    host_frame = validate_features(frame)
    models["__host__"] = LiveModel.fit("__host__", host_frame, target_fpr=target_fpr)
    for application, group in frame.groupby("application"):
        if len(group) >= min_rows:
            models[str(application)] = LiveModel.fit(str(application), group, target_fpr=target_fpr, seed=43)

    model_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(model_dir, 0o700)
    version = datetime.now(timezone.utc).strftime("v%Y%m%dT%H%M%SZ_") + uuid.uuid4().hex[:6]
    version_dir = model_dir / version
    version_dir.mkdir(mode=0o700)
    artifact = version_dir / "live_models.joblib"
    joblib.dump(models, artifact, compress=3)
    os.chmod(artifact, 0o600)
    manifest = {
        "product": "SENTINEL AI Live ML",
        "version": version,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "training_source": "user_approved_live_feature_windows",
        "training_rows": len(rows),
        "target_false_positive_rate": target_fpr,
        "feature_columns": FEATURE_COLUMNS,
        "feature_contract_version": FEATURE_CONTRACT_VERSION,
        "loopback_policy": "exclude IPv4 127.0.0.0/8, IPv6 ::1, and IPv4-mapped IPv6 loopback sockets",
        "models": {name: {"fit_rows": m.fit_rows, "calibration_rows": m.calibration_rows}
                   for name, m in models.items()},
        "artifact": artifact.name,
        "sha256": _sha(artifact),
        "warning": "Calibration describes reviewed baseline windows, not attack detection probability.",
    }
    (version_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    (version_dir / "manifest.json").chmod(0o600)
    tmp = model_dir / ".current.tmp"
    tmp.write_text(json.dumps({"version": version}) + "\n", encoding="utf-8")
    tmp.replace(model_dir / "current.json")
    return manifest


def load_live_models(model_dir: Path) -> tuple[dict[str, LiveModel], dict[str, Any]] | tuple[None, None]:
    pointer = model_dir / "current.json"
    if not pointer.exists():
        return None, None
    try:
        version = json.loads(pointer.read_text())["version"]
        if not isinstance(version, str) or Path(version).name != version:
            raise ValueError("invalid model version pointer")
        version_dir = model_dir / version
        manifest = json.loads((version_dir / "manifest.json").read_text())
        if manifest.get("feature_columns") != FEATURE_COLUMNS:
            raise ValueError("live model feature schema does not match this application")
        if manifest.get("feature_contract_version") != FEATURE_CONTRACT_VERSION:
            # A pre-loopback-exclusion model is semantically incompatible even
            # if the numeric feature column names happen to be identical.
            return None, None
        artifact_name = manifest.get("artifact")
        if not isinstance(artifact_name, str) or Path(artifact_name).name != artifact_name:
            raise ValueError("invalid model artifact path")
        artifact = version_dir / artifact_name
        if _sha(artifact) != manifest["sha256"]:
            raise ValueError("model artifact checksum mismatch")
        # Load only artifacts produced by SENTINEL's own local training process.
        models = joblib.load(artifact)
        if not isinstance(models, dict) or "__host__" not in models:
            raise ValueError("invalid live model bundle")
        return models, manifest
    except Exception as exc:
        raise RuntimeError(f"cannot load SENTINEL live model: {exc}") from exc


def list_live_versions(model_dir: Path) -> list[dict[str, Any]]:
    pointer = model_dir / "current.json"
    current = None
    if pointer.exists():
        try:
            current = json.loads(pointer.read_text()).get("version")
        except (OSError, json.JSONDecodeError):
            current = None
    results = []
    if not model_dir.exists():
        return results
    for folder in sorted(model_dir.iterdir(), reverse=True):
        manifest_path = folder / "manifest.json"
        if not folder.is_dir() or not manifest_path.is_file():
            continue
        try:
            manifest = json.loads(manifest_path.read_text())
            results.append({"version": manifest["version"], "created_at": manifest.get("created_at"),
                            "training_rows": manifest.get("training_rows"), "current": folder.name == current,
                            "compatible": manifest.get("feature_contract_version") == FEATURE_CONTRACT_VERSION,
                            "training_source": manifest.get("training_source")})
        except (OSError, KeyError, json.JSONDecodeError):
            continue
    return results


def activate_live_version(model_dir: Path, version: str) -> dict[str, Any]:
    folder = model_dir / version
    manifest_path = folder / "manifest.json"
    if not folder.is_dir() or not manifest_path.is_file() or Path(version).name != version:
        raise ValueError("requested model version does not exist")
    manifest = json.loads(manifest_path.read_text())
    if manifest.get("feature_contract_version") != FEATURE_CONTRACT_VERSION:
        raise ValueError("model was trained before loopback exclusion; collect and approve a new baseline before rollback")
    artifact_name = manifest.get("artifact")
    if not isinstance(artifact_name, str) or Path(artifact_name).name != artifact_name:
        raise ValueError("invalid model artifact name")
    artifact = folder / artifact_name
    if _sha(artifact) != manifest.get("sha256"):
        raise ValueError("model artifact checksum mismatch; refusing rollback")
    # Validate that the trusted local artifact can be loaded before activation.
    loaded = joblib.load(artifact)
    if not isinstance(loaded, dict) or "__host__" not in loaded:
        raise ValueError("invalid model bundle; refusing rollback")
    tmp = model_dir / ".current.tmp"
    tmp.write_text(json.dumps({"version": version}) + "\n", encoding="utf-8")
    tmp.replace(model_dir / "current.json")
    return manifest
