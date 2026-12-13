from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import ensure_private_dir
from .addressing import is_loopback_ip, is_loopback_row
from .schema import FEATURE_CONTRACT_VERSION

_SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  category TEXT NOT NULL,
  severity TEXT NOT NULL,
  title TEXT NOT NULL,
  summary TEXT NOT NULL,
  process_name TEXT,
  pid INTEGER,
  remote_ip TEXT,
  remote_port INTEGER,
  protocol TEXT,
  direction TEXT,
  classification TEXT,
  evidence_json TEXT NOT NULL DEFAULT '{}',
  notified INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts DESC);
CREATE TABLE IF NOT EXISTS connections (
  connection_key TEXT PRIMARY KEY,
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1,
  process_name TEXT NOT NULL,
  pid INTEGER,
  process_start REAL,
  executable TEXT,
  local_ip TEXT,
  local_port INTEGER,
  remote_ip TEXT,
  remote_port INTEGER,
  protocol TEXT NOT NULL,
  status TEXT,
  direction TEXT NOT NULL,
  trust_state TEXT NOT NULL DEFAULT 'UNKNOWN'
);
CREATE INDEX IF NOT EXISTS idx_connections_active ON connections(active, last_seen DESC);
CREATE TABLE IF NOT EXISTS destinations (
  ip TEXT PRIMARY KEY,
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  observations INTEGER NOT NULL DEFAULT 1,
  scope TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS trust_rules (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ip TEXT NOT NULL,
  process_name TEXT NOT NULL DEFAULT '*',
  decision TEXT NOT NULL CHECK(decision IN ('APPROVED','REJECTED')),
  reason TEXT NOT NULL DEFAULT 'User decision',
  created_at TEXT NOT NULL,
  expires_at TEXT,
  UNIQUE(ip, process_name)
);
CREATE TABLE IF NOT EXISTS feature_windows (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  application TEXT NOT NULL,
  features_json TEXT NOT NULL,
  review_status TEXT NOT NULL DEFAULT 'UNREVIEWED' CHECK(review_status IN ('UNREVIEWED','APPROVED_NORMAL','REJECTED')),
  model_version TEXT,
  anomaly_score REAL,
  classification TEXT,
  feature_contract_version INTEGER NOT NULL DEFAULT 2
);
CREATE INDEX IF NOT EXISTS idx_feature_review ON feature_windows(review_status, application, ts);
CREATE TABLE IF NOT EXISTS model_state (
  singleton INTEGER PRIMARY KEY CHECK(singleton=1),
  version TEXT NOT NULL,
  created_at TEXT NOT NULL,
  training_rows INTEGER NOT NULL,
  target_fpr REAL NOT NULL,
  artifact_sha256 TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS runtime_state (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
"""


class Store:
    def __init__(self, path: Path):
        self.path = path
        ensure_private_dir(path.parent)
        self._init_lock = threading.Lock()
        self.initialize()

    def connect(self) -> sqlite3.Connection:
        con = sqlite3.connect(self.path, timeout=10)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA busy_timeout=10000")
        con.execute("PRAGMA foreign_keys=ON")
        return con

    @contextmanager
    def connection(self):
        con = self.connect()
        try:
            yield con
            con.commit()
        except Exception:
            con.rollback()
            raise
        finally:
            con.close()

    def initialize(self) -> None:
        with self._init_lock, self.connection() as con:
            con.executescript(_SCHEMA)
            # Existing 0.3.0 databases predate loopback exclusion. Preserve their
            # historical rows, but tag them as contract v1 so they cannot enter
            # a v2 baseline or contaminate the new model.
            columns = {row[1] for row in con.execute("PRAGMA table_info(feature_windows)").fetchall()}
            if "feature_contract_version" not in columns:
                con.execute("ALTER TABLE feature_windows ADD COLUMN feature_contract_version INTEGER NOT NULL DEFAULT 1")
            con.execute("CREATE INDEX IF NOT EXISTS idx_feature_contract_review ON feature_windows(feature_contract_version, review_status, application, ts)")
        try:
            self.path.chmod(0o600)
        except OSError:
            pass

    @staticmethod
    def now() -> str:
        return datetime.now(timezone.utc).isoformat(timespec="seconds")

    def add_event(self, *, category: str, severity: str, title: str, summary: str,
                  process_name: str | None = None, pid: int | None = None,
                  remote_ip: str | None = None, remote_port: int | None = None,
                  protocol: str | None = None, direction: str | None = None,
                  classification: str | None = None, evidence: dict[str, Any] | None = None,
                  notified: bool = False) -> int:
        if is_loopback_ip(remote_ip):
            return 0
        with self.connection() as con:
            cur = con.execute(
                """INSERT INTO events(ts,category,severity,title,summary,process_name,pid,remote_ip,
                   remote_port,protocol,direction,classification,evidence_json,notified)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (self.now(), category, severity, title, summary, process_name, pid, remote_ip,
                 remote_port, protocol, direction, classification,
                 json.dumps(evidence or {}, separators=(",", ":")), int(notified)),
            )
            return int(cur.lastrowid)

    def upsert_connection(self, item: dict[str, Any]) -> None:
        if is_loopback_row(item):
            return
        with self.connection() as con:
            con.execute(
                """INSERT INTO connections(connection_key,first_seen,last_seen,active,process_name,pid,
                   process_start,executable,local_ip,local_port,remote_ip,remote_port,protocol,status,direction,trust_state)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(connection_key) DO UPDATE SET last_seen=excluded.last_seen, active=1,
                   status=excluded.status, trust_state=excluded.trust_state""",
                (item["connection_key"], item["first_seen"], item["last_seen"], 1,
                 item["process_name"], item.get("pid"), item.get("process_start"), item.get("executable"),
                 item.get("local_ip"), item.get("local_port"), item.get("remote_ip"), item.get("remote_port"),
                 item["protocol"], item.get("status"), item["direction"], item.get("trust_state", "UNKNOWN")),
            )

    def mark_connections_inactive_except(self, active_keys: list[str]) -> None:
        # Avoid SQLite's bind-variable limit when a host has many sockets.
        with self.connection() as con:
            con.execute("UPDATE connections SET active=0")
            for start in range(0, len(active_keys), 900):
                batch = active_keys[start:start + 900]
                placeholders = ",".join("?" for _ in batch)
                con.execute(f"UPDATE connections SET active=1 WHERE connection_key IN ({placeholders})", batch)

    def observe_destination(self, ip: str, scope: str) -> bool:
        """Return True on first observation; localhost is deliberately ignored."""
        if is_loopback_ip(ip):
            return False
        now = self.now()
        with self.connection() as con:
            row = con.execute("SELECT ip FROM destinations WHERE ip=?", (ip,)).fetchone()
            is_new = row is None
            con.execute(
                """INSERT INTO destinations(ip,first_seen,last_seen,observations,scope) VALUES(?,?,?,?,?)
                   ON CONFLICT(ip) DO UPDATE SET last_seen=excluded.last_seen, observations=observations+1""",
                (ip, now, now, 1, scope),
            )
            return is_new

    def trust_state(self, ip: str, process_name: str) -> str:
        now = self.now()
        with self.connection() as con:
            row = con.execute(
                """SELECT decision FROM trust_rules WHERE ip=? AND process_name IN (?, '*')
                   AND (expires_at IS NULL OR expires_at>?)
                   ORDER BY CASE WHEN process_name=? THEN 0 ELSE 1 END LIMIT 1""",
                (ip, process_name, now, process_name),
            ).fetchone()
        if row is None:
            return "UNKNOWN"
        return "TRUSTED" if row["decision"] == "APPROVED" else "REJECTED"

    def set_trust(self, ip: str, process_name: str, decision: str, reason: str = "User decision", days: int = 30) -> None:
        if is_loopback_ip(ip):
            raise ValueError("localhost/loopback addresses are excluded and cannot receive trust decisions")
        from datetime import timedelta
        now_dt = datetime.now(timezone.utc)
        expires = (now_dt + timedelta(days=days)).isoformat(timespec="seconds") if days > 0 else None
        with self.connection() as con:
            con.execute(
                """INSERT INTO trust_rules(ip,process_name,decision,reason,created_at,expires_at)
                   VALUES(?,?,?,?,?,?) ON CONFLICT(ip,process_name) DO UPDATE SET
                   decision=excluded.decision,reason=excluded.reason,created_at=excluded.created_at,expires_at=excluded.expires_at""",
                (ip, process_name, decision, reason, now_dt.isoformat(timespec="seconds"), expires),
            )
        self.add_event(category="trust", severity="INFO", title=f"Trust decision: {decision}",
                       summary=f"{process_name} → {ip}; expires: {expires or 'never'}.",
                       process_name=process_name, remote_ip=ip, classification=decision,
                       evidence={"reason": reason, "expires_at": expires})

    def add_feature_window(self, application: str, features: dict[str, float], *,
                           anomaly_score: float | None = None, classification: str = "LEARNING",
                           model_version: str | None = None) -> int:
        with self.connection() as con:
            cur = con.execute(
                "INSERT INTO feature_windows(ts,application,features_json,model_version,anomaly_score,classification,feature_contract_version) VALUES(?,?,?,?,?,?,?)",
                (self.now(), application, json.dumps(features, separators=(",", ":")), model_version, anomaly_score, classification, FEATURE_CONTRACT_VERSION),
            )
            return int(cur.lastrowid)

    def review_feature(self, feature_id: int, decision: str) -> None:
        mapping = {"approve": "APPROVED_NORMAL", "reject": "REJECTED"}
        if decision not in mapping:
            raise ValueError("decision must be approve or reject")
        with self.connection() as con:
            cur = con.execute("UPDATE feature_windows SET review_status=? WHERE id=? AND feature_contract_version=?",
                              (mapping[decision], feature_id, FEATURE_CONTRACT_VERSION))
            if cur.rowcount != 1:
                raise ValueError("feature window not found")

    def approved_feature_rows(self) -> list[dict[str, Any]]:
        with self.connection() as con:
            rows = con.execute("SELECT application,features_json FROM feature_windows WHERE review_status='APPROVED_NORMAL' AND feature_contract_version=? ORDER BY ts",
                               (FEATURE_CONTRACT_VERSION,)).fetchall()
        return [{"application": r["application"], **json.loads(r["features_json"])} for r in rows]

    def list_rows(self, table: str, limit: int = 100) -> list[dict[str, Any]]:
        allowed = {"events", "connections", "feature_windows", "trust_rules"}
        if table not in allowed:
            raise ValueError("unsupported table")
        with self.connection() as con:
            if table == "connections":
                rows = con.execute("SELECT * FROM connections WHERE active=1 ORDER BY last_seen DESC").fetchall()
            elif table == "events":
                rows = con.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit * 4,)).fetchall()
            elif table == "feature_windows":
                # Show only current-contract windows. Legacy windows may contain
                # localhost activity and are retained for history, not retraining.
                rows = con.execute("SELECT * FROM feature_windows WHERE review_status='UNREVIEWED' AND feature_contract_version=? ORDER BY id ASC LIMIT ?",
                                   (FEATURE_CONTRACT_VERSION, limit)).fetchall()
            else:
                rows = con.execute("SELECT * FROM trust_rules ORDER BY id DESC").fetchall()
            result = [dict(r) for r in rows]
        if table == "connections":
            result = [row for row in result if not is_loopback_row(row)][:limit]
        elif table == "events":
            result = [row for row in result if not is_loopback_ip(row.get("remote_ip"))][:limit]
        elif table == "trust_rules":
            result = [row for row in result if not is_loopback_ip(row.get("ip"))][:limit]
        for row in result:
            if "evidence_json" in row:
                row["evidence"] = json.loads(row.pop("evidence_json"))
            if "features_json" in row:
                row["features"] = json.loads(row.pop("features_json"))
        return result

    def counts(self) -> dict[str, int]:
        with self.connection() as con:
            active_rows = con.execute("SELECT local_ip,remote_ip FROM connections WHERE active=1").fetchall()
            event_rows = con.execute("SELECT remote_ip FROM events").fetchall()
            approved_rules = con.execute("SELECT ip FROM trust_rules WHERE decision='APPROVED'").fetchall()
            return {
                "active_connections": sum(1 for row in active_rows if not is_loopback_row(dict(row))),
                "events": sum(1 for row in event_rows if not is_loopback_ip(row["remote_ip"])),
                "unreviewed_windows": con.execute("SELECT COUNT(*) FROM feature_windows WHERE review_status='UNREVIEWED' AND feature_contract_version=?", (FEATURE_CONTRACT_VERSION,)).fetchone()[0],
                "approved_windows": con.execute("SELECT COUNT(*) FROM feature_windows WHERE review_status='APPROVED_NORMAL' AND feature_contract_version=?", (FEATURE_CONTRACT_VERSION,)).fetchone()[0],
                "trusted_rules": sum(1 for row in approved_rules if not is_loopback_ip(row["ip"])),
            }

    def set_runtime(self, key: str, value: str) -> None:
        with self.connection() as con:
            con.execute("INSERT INTO runtime_state(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))

    def runtime(self) -> dict[str, str]:
        with self.connection() as con:
            rows = con.execute("SELECT key,value FROM runtime_state").fetchall()
        return {r["key"]: r["value"] for r in rows}

    def revoke_trust(self, ip: str, process_name: str) -> None:
        if is_loopback_ip(ip):
            # Permit cleanup of legacy loopback rules without recording a new
            # trust event. New approvals/rejections for localhost are forbidden.
            with self.connection() as con:
                con.execute("DELETE FROM trust_rules WHERE ip=? AND process_name=?", (ip, process_name))
            return
        with self.connection() as con:
            con.execute("DELETE FROM trust_rules WHERE ip=? AND process_name=?", (ip, process_name))
        self.add_event(category="trust", severity="INFO", title="Trust revoked",
                       summary=f"Trust approval for {process_name} → {ip} was revoked.",
                       process_name=process_name, remote_ip=ip, classification="UNKNOWN")


    def prune(self, retention_days: int = 90, inactive_connection_days: int = 7) -> dict[str, int]:
        from datetime import timedelta
        if not 1 <= retention_days <= 3650:
            raise ValueError("retention_days must be between 1 and 3650")
        now = datetime.now(timezone.utc)
        event_cutoff = (now - timedelta(days=retention_days)).isoformat(timespec="seconds")
        connection_cutoff = (now - timedelta(days=inactive_connection_days)).isoformat(timespec="seconds")
        with self.connection() as con:
            events = con.execute("DELETE FROM events WHERE ts<?", (event_cutoff,)).rowcount
            connections = con.execute("DELETE FROM connections WHERE active=0 AND last_seen<?", (connection_cutoff,)).rowcount
            features = con.execute("DELETE FROM feature_windows WHERE review_status!='APPROVED_NORMAL' AND ts<?", (event_cutoff,)).rowcount
        return {"events": max(0, events), "inactive_connections": max(0, connections),
                "unapproved_feature_windows": max(0, features)}
