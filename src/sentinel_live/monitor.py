from __future__ import annotations

import shutil
import subprocess
import threading
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import psutil

from .collector import SocketCollector
from .addressing import is_loopback_row
from .detector import load_live_models
from .feature_windows import WindowBuilder
from .store import Store


class LiveMonitor:
    def __init__(self, store: Store, data_dir: Path, *, poll_seconds: float = 2.0,
                 window_seconds: int = 60, emit_seconds: int = 10, notifications: bool = True,
                 retention_days: int = 90):
        self.store = store
        self.data_dir = data_dir
        self.poll_seconds = max(1.0, poll_seconds)
        self.emit_seconds = max(5, emit_seconds)
        self.collector = SocketCollector()
        self.windows = WindowBuilder(window_seconds)
        self.stop_event = threading.Event()
        self.state_lock = threading.Lock()
        self.state: dict[str, Any] = {
            "running": False,
            "poll_seconds": self.poll_seconds,
            "started_at": None,
            "last_poll": None,
            "visibility": "NOT_STARTED",
            "pid_coverage": 0.0,
            "loopback_excluded": True,
            "last_error": None,
            "model_active": False,
            "model_version": None,
            "model_warning": "No reviewed live baseline model. Monitoring and heuristic checks are active.",
            "cpu_percent": 0.0,
            "memory_percent": 0.0,
        }
        self.notifications = notifications
        self.retention_days = retention_days
        self._last_prune = time.monotonic()
        self._last_seen: dict[str, str] = {}
        self._last_alert: dict[str, float] = {}
        self._last_feature_emit = 0.0
        self._seen_applications: set[str] = set()
        self.models, self.model_manifest = load_live_models(data_dir / "models" / "live")
        if self.models and self.model_manifest:
            self.state["model_active"] = True
            self.state["model_version"] = self.model_manifest["version"]
            self.state["model_warning"] = "Live model trained from user-approved local baseline windows. It is not a malware probability."

    def stop(self) -> None:
        self.stop_event.set()

    def snapshot_state(self) -> dict[str, Any]:
        with self.state_lock:
            return dict(self.state)

    def _notify(self, severity: str, title: str, body: str) -> bool:
        if not self.notifications or not shutil.which("notify-send"):
            return False
        # Desktop notifications are best-effort and never execute network-provided commands.
        urgency = "critical" if severity == "CRITICAL" else "normal"
        try:
            subprocess.run(["notify-send", "-a", "SENTINEL AI", "-u", urgency, title, body[:500]],
                           check=False, timeout=3, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return True
        except (OSError, subprocess.TimeoutExpired):
            return False

    def _emit_alert(self, key: str, severity: str, title: str, body: str, **event: Any) -> None:
        now = time.monotonic()
        if now - self._last_alert.get(key, 0.0) < 300:
            return
        notified = self._notify(severity, title, body) if severity in {"MEDIUM", "HIGH", "CRITICAL"} else False
        self._last_alert[key] = now
        self.store.add_event(severity=severity, title=title, summary=body, notified=notified, **event)

    def _process_snapshot(self, rows: list[dict[str, Any]], now_mono: float) -> None:
        # Enforce localhost exclusion at the ingestion boundary as well as in
        # the collector and feature builder. This protects tests and future
        # alternate telemetry sources from accidentally counting loopback.
        rows = [row for row in rows if not is_loopback_row(row)]
        now_iso = self.store.now()
        current_keys: list[str] = []
        by_app: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for row in rows:
            app = (row.get("process_name") or "unknown").lower()[:64]
            row["application"] = app
            by_app[app].append(row)
            current_keys.append(row["connection_key"])
            is_new_connection = row["connection_key"] not in self._last_seen
            if is_new_connection:
                self._last_seen[row["connection_key"]] = now_iso
            row["first_seen"] = self._last_seen[row["connection_key"]]
            row["last_seen"] = now_iso

            remote_ip = row.get("remote_ip")
            if remote_ip:
                is_new_destination = (self.store.observe_destination(remote_ip, row.get("scope", "UNPARSED"))
                                      if is_new_connection else False)
                trust = self.store.trust_state(remote_ip, app)
                row["trust_state"] = "LOCAL" if row.get("scope") in {"LOOPBACK", "PRIVATE_NETWORK", "LINK_LOCAL", "MULTICAST"} else trust
                if is_new_connection:
                    self.windows.record_start(app, row, now=now_mono, new_destination=is_new_destination)
                    if row.get("scope") == "PUBLIC" and trust == "UNKNOWN":
                        self.store.add_event(
                            category="new_destination", severity="INFO", title="New external connection observed",
                            summary=f"{app} opened {row['protocol']} connection to {remote_ip}:{row.get('remote_port')}. No reputation verdict is available.",
                            process_name=app, pid=row.get("pid"), remote_ip=remote_ip,
                            remote_port=row.get("remote_port"), protocol=row.get("protocol"),
                            direction=row.get("direction"), classification="UNKNOWN",
                            evidence={"first_observed": is_new_destination, "process_executable": row.get("executable"),
                                      "socket_status": row.get("status"), "scope": row.get("scope")},
                        )
                self.store.upsert_connection(row)
                if trust == "REJECTED" and row.get("scope") == "PUBLIC":
                    self._emit_alert(
                        f"rejected:{app}:{remote_ip}", "MEDIUM", "User-rejected destination contacted",
                        f"{app} contacted {remote_ip}. Your trust rule marks this relationship as rejected; no traffic has been blocked.",
                        category="trust_violation", process_name=app, pid=row.get("pid"), remote_ip=remote_ip,
                        remote_port=row.get("remote_port"), protocol=row.get("protocol"), direction=row.get("direction"),
                        classification="USER_REJECTED", evidence={"rule": "user_rejected", "action_taken": "none"},
                    )
            else:
                self.store.upsert_connection(row)

            if app not in self._seen_applications:
                self._seen_applications.add(app)
                self.store.add_event(category="process", severity="INFO", title="Application first observed",
                                     summary=f"Process name '{app}' appeared in the visible socket table. This is not a malware verdict.",
                                     process_name=app, pid=row.get("pid"), classification="NEW_OBSERVATION",
                                     evidence={"executable": row.get("executable"), "pid": row.get("pid")})

        self.store.mark_connections_inactive_except(current_keys)
        current_key_set = set(current_keys)
        for old_key in list(self._last_seen):
            if old_key not in current_key_set:
                self._last_seen.pop(old_key, None)
        self._emit_feature_windows(by_app, now_mono)

    def _emit_feature_windows(self, by_app: dict[str, list[dict[str, Any]]], now_mono: float) -> None:
        if now_mono - self._last_feature_emit < self.emit_seconds:
            return
        self._last_feature_emit = now_mono
        for app, current in by_app.items():
            features = self.windows.build(app, current, now=now_mono)
            if not features:
                continue
            model = None
            if self.models:
                model = self.models.get(app) or self.models.get("__host__")
            if model:
                result = model.score(features)
                classification = result["classification"]
                score = result["ensemble_score"]
                self.store.add_feature_window(app, features, anomaly_score=score,
                                              classification=classification,
                                              model_version=self.model_manifest.get("version") if self.model_manifest else None)
                if result["anomaly"]:
                    reasons = result["reasons"] or [{"note": "multivariate deviation from reviewed baseline"}]
                    both = result["isolation_flag"] and result["statistical_flag"]
                    severity = "HIGH" if both and result["ensemble_score"] >= 1.5 else "MEDIUM"
                    self._emit_alert(
                        f"ml:{app}", severity, "Behavioral anomaly detected",
                        f"{app}: behavior differs from reviewed baseline. Evidence: {reasons}. Anomaly score is not a probability of compromise.",
                        category="ml_anomaly", process_name=app, classification="SUSPICIOUS",
                        evidence={"features": features, "model_result": result,
                                  "model_version": self.model_manifest.get("version") if self.model_manifest else None},
                    )
            else:
                self.store.add_feature_window(app, features, classification="LEARNING")
            # Deterministic high-signal checks remain active even after an ML model is trained.
            self._heuristic_checks(app, current, features)

    def _heuristic_checks(self, app: str, current: list[dict[str, Any]], f: dict[str, float]) -> None:
        # Transparent investigation heuristics, not ML and not a malware verdict.
        rules = []
        if f["connection_count"] >= 60 and f["unique_destinations"] >= 25:
            rules.append(("HIGH", "High connection and destination burst", "A process opened many connections to many distinct destinations inside the rolling window."))
        if f["connection_count"] >= 40 and f["unique_destination_ports"] >= 20:
            rules.append(("MEDIUM", "Possible outbound port sweep pattern", "A process contacted many distinct destination ports in the rolling window."))
        if f["pending_connections"] >= 20:
            rules.append(("MEDIUM", "Many pending connection attempts", "A process currently has many sockets in SYN_SENT state."))
        for severity, title, why in rules:
            self._emit_alert(f"heuristic:{app}:{title}", severity, title, f"{app}: {why} This is a heuristic indicator, not proof of malicious activity.",
                             category="heuristic", process_name=app, classification="SUSPICIOUS",
                             evidence={"features": f, "rule": title, "action_taken": "none"})

    def run(self) -> None:
        self.state.update({"running": True, "started_at": self.store.now()})
        self.store.set_runtime("monitor_state", "RUNNING")
        try:
            while not self.stop_event.is_set():
                start = time.monotonic()
                try:
                    rows = self.collector.collect()
                    self._process_snapshot(rows, time.monotonic())
                    if time.monotonic() - self._last_prune >= 3600:
                        removed = self.store.prune(self.retention_days)
                        self._last_prune = time.monotonic()
                        if any(removed.values()):
                            self.store.add_event(category="maintenance", severity="INFO", title="Retention cleanup completed",
                                                 summary=f"Pruned old records: {removed}", evidence=removed)
                    with self.state_lock:
                        self.state.update({"last_poll": self.store.now(), "visibility": self.collector.last_visibility,
                                           "pid_coverage": round(self.collector.last_pid_coverage, 3),
                                           "loopback_excluded": True,
                                           "cpu_percent": psutil.cpu_percent(interval=None),
                                           "memory_percent": psutil.virtual_memory().percent,
                                           "last_error": None})
                except Exception as exc:
                    with self.state_lock:
                        self.state["last_error"] = f"{type(exc).__name__}: {exc}"
                    self.store.add_event(category="collector_error", severity="MEDIUM", title="Telemetry collection error",
                                         summary=f"{type(exc).__name__}: {exc}", classification="COLLECTOR_ERROR")
                elapsed = time.monotonic() - start
                self.stop_event.wait(max(0.1, self.poll_seconds - elapsed))
        finally:
            with self.state_lock:
                self.state["running"] = False
            self.store.set_runtime("monitor_state", "STOPPED")
