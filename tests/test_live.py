from __future__ import annotations

import tempfile
import unittest
import socket
import json
import sqlite3
from types import SimpleNamespace
from unittest.mock import patch
from pathlib import Path

import numpy as np
import pandas as pd

from sentinel_live.collector import SocketCollector
from sentinel_live.addressing import is_loopback_ip, is_loopback_row
from sentinel_live.detector import activate_live_version, list_live_versions, load_live_models, train_live
from sentinel_live.feature_windows import WindowBuilder
from sentinel_live.monitor import LiveMonitor
from sentinel_live.schema import FEATURE_COLUMNS, FEATURE_CONTRACT_VERSION, validate_features
from sentinel_live.store import Store


class FeatureTests(unittest.TestCase):
    def test_live_window_features(self):
        builder = WindowBuilder(60)
        row = {"remote_ip": "8.8.8.8", "remote_port": 443, "direction": "OUTBOUND",
               "status": "ESTABLISHED"}
        builder.record_start("firefox", row, now=10.0, new_destination=True)
        current = [dict(row), {"direction": "LISTENING", "status": "LISTEN", "remote_ip": None}]
        features = builder.build("firefox", current, now=20.0)
        self.assertEqual(set(features), set(FEATURE_COLUMNS))
        self.assertEqual(features["connection_count"], 1)
        self.assertEqual(features["unique_destinations"], 1)
        self.assertEqual(features["new_destinations"], 1)
        self.assertEqual(features["outbound_connections"], 1)
        self.assertEqual(features["bound_sockets"], 1)

    def test_rejects_invalid_features(self):
        frame = pd.DataFrame([{c: 0 for c in FEATURE_COLUMNS}])
        frame.loc[0, "connection_count"] = -1
        with self.assertRaises(ValueError):
            validate_features(frame)


    def test_pre_loopback_model_is_not_loaded_or_rollbackable(self):
        rng = np.random.default_rng(27)
        rows = []
        for _ in range(220):
            rows.append({
                "application": "firefox",
                "connection_count": max(0, rng.normal(15, 2)),
                "unique_destinations": max(0, rng.normal(4, .8)),
                "unique_destination_ports": max(0, rng.normal(2, .3)),
                "pending_connections": max(0, rng.normal(.2, .1)),
                "new_destinations": max(0, rng.normal(.5, .2)),
                "established_connections": max(0, rng.normal(7, 1)),
                "bound_sockets": max(0, rng.normal(.1, .1)),
                "outbound_connections": max(0, rng.normal(11, 1.5)),
                "inbound_connections": max(0, rng.normal(.05, .03)),
            })
        with tempfile.TemporaryDirectory() as td:
            model_dir = Path(td) / "models"
            manifest = train_live(rows, model_dir, min_rows=200)
            manifest_path = model_dir / manifest["version"] / "manifest.json"
            saved = json.loads(manifest_path.read_text())
            saved["feature_contract_version"] = 1
            manifest_path.write_text(json.dumps(saved))
            self.assertEqual(load_live_models(model_dir), (None, None))
            self.assertFalse(list_live_versions(model_dir)[0]["compatible"])
            with self.assertRaises(ValueError):
                activate_live_version(model_dir, manifest["version"])



class StoreTests(unittest.TestCase):
    def test_review_and_trust(self):
        with tempfile.TemporaryDirectory() as td:
            store = Store(Path(td) / "sentinel.sqlite3")
            ident = store.add_feature_window("firefox", {c: 1 for c in FEATURE_COLUMNS})
            store.review_feature(ident, "approve")
            self.assertEqual(len(store.approved_feature_rows()), 1)
            self.assertEqual(store.trust_state("203.0.113.4", "firefox"), "UNKNOWN")
            store.set_trust("203.0.113.4", "firefox", "APPROVED", days=30)
            self.assertEqual(store.trust_state("203.0.113.4", "firefox"), "TRUSTED")
            store.revoke_trust("203.0.113.4", "firefox")
            self.assertEqual(store.trust_state("203.0.113.4", "firefox"), "UNKNOWN")

    def test_retention_keeps_approved_baseline(self):
        with tempfile.TemporaryDirectory() as td:
            store = Store(Path(td) / "sentinel.sqlite3")
            approved = store.add_feature_window("firefox", {c: 1 for c in FEATURE_COLUMNS})
            pending = store.add_feature_window("firefox", {c: 2 for c in FEATURE_COLUMNS})
            store.review_feature(approved, "approve")
            with store.connection() as con:
                con.execute("UPDATE feature_windows SET ts='2000-01-01T00:00:00+00:00'")
                con.execute("INSERT INTO events(ts,category,severity,title,summary,evidence_json) VALUES('2000-01-01T00:00:00+00:00','test','INFO','old','old','{}')")
            removed = store.prune(retention_days=30)
            self.assertEqual(removed["unapproved_feature_windows"], 1)
            self.assertEqual(removed["events"], 1)
            self.assertEqual(len(store.approved_feature_rows()), 1)
            self.assertNotEqual(pending, approved)


class ModelTests(unittest.TestCase):
    def test_train_save_load_and_score(self):
        rng = np.random.default_rng(4)
        rows = []
        for i in range(240):
            row = {
                "application": "firefox",
                "connection_count": max(0, rng.normal(18, 3)),
                "unique_destinations": max(0, rng.normal(5, 1.2)),
                "unique_destination_ports": max(0, rng.normal(2, .5)),
                "pending_connections": max(0, rng.normal(.5, .4)),
                "new_destinations": max(0, rng.normal(.8, .5)),
                "established_connections": max(0, rng.normal(8, 2)),
                "bound_sockets": max(0, rng.normal(.2, .2)),
                "outbound_connections": max(0, rng.normal(12, 2.5)),
                "inbound_connections": max(0, rng.normal(.1, .1)),
            }
            rows.append(row)
        with tempfile.TemporaryDirectory() as td:
            manifest = train_live(rows, Path(td) / "models", min_rows=200)
            self.assertEqual(manifest["training_rows"], 240)
            models, loaded_manifest = load_live_models(Path(td) / "models")
            self.assertIn("__host__", models)
            result = models["firefox"].score({k: v for k, v in rows[0].items() if k != "application"})
            self.assertIn(result["classification"], {"BASELINE_LIKE", "ANOMALOUS"})
            self.assertEqual(loaded_manifest["version"], manifest["version"])
            versions = list_live_versions(Path(td) / "models")
            self.assertEqual(len(versions), 1)
            self.assertTrue(versions[0]["current"])
            rolled = activate_live_version(Path(td) / "models", manifest["version"])
            self.assertEqual(rolled["version"], manifest["version"])

    def test_monitor_routes_live_feature_window_into_ml(self):
        rng = np.random.default_rng(9)
        rows = []
        for _ in range(240):
            rows.append({
                "application": "firefox",
                "connection_count": max(0, rng.normal(16, 2)),
                "unique_destinations": max(0, rng.normal(5, .8)),
                "unique_destination_ports": max(0, rng.normal(2, .3)),
                "pending_connections": max(0, rng.normal(.2, .15)),
                "new_destinations": max(0, rng.normal(.7, .3)),
                "established_connections": max(0, rng.normal(8, 1.5)),
                "bound_sockets": max(0, rng.normal(.1, .1)),
                "outbound_connections": max(0, rng.normal(13, 2)),
                "inbound_connections": max(0, rng.normal(.05, .05)),
            })
        with tempfile.TemporaryDirectory() as td:
            data_dir = Path(td)
            train_live(rows, data_dir / "models" / "live", min_rows=200)
            store = Store(data_dir / "sentinel.sqlite3")
            monitor = LiveMonitor(store, data_dir, notifications=False, emit_seconds=5)
            snapshot = []
            for i in range(80):
                ip = f"11.1.{i // 250}.{i % 250 + 1}"
                snapshot.append({
                    "connection_key": f"test-{i}", "process_name": "firefox", "application": "firefox",
                    "pid": 1234, "process_start": 1000.0, "executable": "/usr/bin/firefox",
                    "local_ip": "10.0.0.2", "local_port": 40000 + i,
                    "remote_ip": ip, "remote_port": 2000 + i, "protocol": "TCP",
                    "status": "ESTABLISHED", "direction": "OUTBOUND", "scope": "PUBLIC",
                })
            monitor._process_snapshot(snapshot, now_mono=1000.0)
            recent = store.list_rows("events", 100)
            self.assertTrue(any(e["category"] in {"ml_anomaly", "heuristic"} for e in recent))
            self.assertGreaterEqual(store.counts()["unreviewed_windows"], 1)


class LoopbackExclusionTests(unittest.TestCase):
    def test_loopback_address_recognition(self):
        for ip in ("127.0.0.1", "127.12.34.56", "::1", "::1%lo", "::ffff:127.0.0.1", "localhost"):
            with self.subTest(ip=ip):
                self.assertTrue(is_loopback_ip(ip))
        for ip in ("192.168.1.10", "10.0.0.4", "8.8.8.8", "fe80::1", "0.0.0.0", "::"):
            with self.subTest(ip=ip):
                self.assertFalse(is_loopback_ip(ip))

    def test_feature_builder_does_not_learn_loopback(self):
        builder = WindowBuilder(60)
        loopback = {"local_ip": "127.0.0.1", "remote_ip": "127.0.0.1", "remote_port": 5000,
                    "direction": "OUTBOUND", "status": "ESTABLISHED"}
        builder.record_start("firefox", loopback, now=10, new_destination=True)
        self.assertIsNone(builder.build("firefox", [loopback], now=20))

    def test_collector_filters_loopback_endpoints(self):
        def conn(local, remote, status, kind=socket.SOCK_STREAM):
            return SimpleNamespace(laddr=local, raddr=remote, status=status, type=kind, pid=None)

        raw = [
            conn(("127.0.0.1", 8000), (), "LISTEN"),
            conn(("127.0.0.1", 40000), ("127.0.0.1", 8000), "ESTABLISHED"),
            conn(("::ffff:127.0.0.2", 40001), ("::ffff:127.0.0.1", 8001), "ESTABLISHED"),
            conn(("192.168.1.20", 50000), ("8.8.8.8", 443), "ESTABLISHED"),
            conn(("0.0.0.0", 22), (), "LISTEN"),
        ]
        collector = SocketCollector()
        with patch("sentinel_live.collector.psutil.net_connections", return_value=raw):
            rows = collector.collect()
        self.assertEqual(len(rows), 2)
        self.assertEqual(collector.last_loopback_filtered, 3)
        self.assertFalse(any(is_loopback_row(row) for row in rows))
        self.assertTrue(any(row["remote_ip"] == "8.8.8.8" for row in rows))

    def test_store_rejects_loopback_history_and_trust(self):
        with tempfile.TemporaryDirectory() as td:
            store = Store(Path(td) / "sentinel.sqlite3")
            self.assertFalse(store.observe_destination("127.0.0.1", "LOOPBACK"))
            self.assertEqual(store.add_event(category="test", severity="INFO", title="local", summary="ignored",
                                             remote_ip="::1"), 0)
            with self.assertRaises(ValueError):
                store.set_trust("127.0.0.1", "firefox", "APPROVED")
            # Revocation remains available to clean up a legacy local rule.
            store.revoke_trust("::1", "firefox")
            self.assertEqual(store.counts()["events"], 0)
            self.assertEqual(store.counts()["trusted_rules"], 0)
            store.upsert_connection({
                "connection_key": "loopback-direct", "first_seen": store.now(), "last_seen": store.now(),
                "process_name": "firefox", "local_ip": "127.0.0.1", "local_port": 5000,
                "remote_ip": "127.0.0.1", "remote_port": 80, "protocol": "TCP",
                "direction": "OUTBOUND", "status": "ESTABLISHED",
            })
            self.assertEqual(store.counts()["active_connections"], 0)

    def test_store_hides_stale_loopback_rows_and_legacy_windows(self):
        with tempfile.TemporaryDirectory() as td:
            store = Store(Path(td) / "sentinel.sqlite3")
            now = store.now()
            with store.connection() as con:
                con.execute("INSERT INTO connections(connection_key,first_seen,last_seen,active,process_name,local_ip,local_port,remote_ip,remote_port,protocol,status,direction) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                            ("old-local", now, now, 1, "firefox", "127.0.0.1", 4000, "127.0.0.1", 80, "TCP", "ESTABLISHED", "OUTBOUND"))
                con.execute("INSERT INTO feature_windows(ts,application,features_json,review_status,feature_contract_version) VALUES(?,?,?,?,?)",
                            (now, "firefox", "{}", "APPROVED_NORMAL", 1))
            self.assertEqual(store.counts()["active_connections"], 0)
            self.assertEqual(store.list_rows("connections", 100), [])
            self.assertEqual(store.approved_feature_rows(), [])
            with store.connection() as con:
                con.execute("INSERT INTO feature_windows(ts,application,features_json,review_status,feature_contract_version) VALUES(?,?,?,?,?)",
                            (now, "firefox", "{}", "APPROVED_NORMAL", FEATURE_CONTRACT_VERSION))
            self.assertEqual(len(store.approved_feature_rows()), 1)


    def test_old_database_migration_marks_legacy_windows_v1(self):
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "old.sqlite3"
            con = sqlite3.connect(db)
            con.execute("CREATE TABLE feature_windows (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, application TEXT NOT NULL, features_json TEXT NOT NULL, review_status TEXT NOT NULL DEFAULT 'UNREVIEWED', model_version TEXT, anomaly_score REAL, classification TEXT)")
            con.execute("CREATE INDEX idx_feature_review ON feature_windows(review_status, application, ts)")
            con.commit()
            con.close()
            store = Store(db)
            with store.connection() as con:
                cols = {row[1] for row in con.execute("PRAGMA table_info(feature_windows)")}
                self.assertIn("feature_contract_version", cols)
                con.execute("INSERT INTO feature_windows(ts,application,features_json,review_status) VALUES(?,?,?,?)",
                            (store.now(), "firefox", "{}", "APPROVED_NORMAL"))
                version = con.execute("SELECT feature_contract_version FROM feature_windows").fetchone()[0]
            self.assertEqual(version, 1)
            self.assertEqual(store.approved_feature_rows(), [])

    def test_monitor_ingestion_boundary_discards_loopback(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            store = Store(root / "sentinel.sqlite3")
            monitor = LiveMonitor(store, root, notifications=False)
            base = {
                "process_name": "firefox", "application": "firefox", "pid": None,
                "process_start": None, "executable": None, "local_port": 45000,
                "remote_port": 443, "protocol": "TCP", "status": "ESTABLISHED",
                "direction": "OUTBOUND", "scope": "PUBLIC", "trust_state": "UNKNOWN",
            }
            local = {**base, "connection_key": "loop", "local_ip": "127.0.0.1", "remote_ip": "127.0.0.1"}
            public = {**base, "connection_key": "public", "local_ip": "192.168.1.20", "remote_ip": "8.8.8.8"}
            monitor._process_snapshot([local, public], now_mono=1000.0)
            visible = store.list_rows("connections", 100)
            self.assertEqual([row["remote_ip"] for row in visible], ["8.8.8.8"])
            self.assertEqual(store.counts()["active_connections"], 1)
            self.assertGreaterEqual(store.counts()["events"], 1)
            self.assertTrue(all(not is_loopback_ip(row.get("remote_ip")) for row in store.list_rows("events", 100)))



class CollectorTests(unittest.TestCase):
    def test_collector_returns_well_formed_snapshot(self):
        collector = SocketCollector()
        rows = collector.collect()
        self.assertIsInstance(rows, list)
        for row in rows:
            self.assertIn("connection_key", row)
            self.assertIn("process_name", row)
            self.assertIn("direction", row)
            self.assertIn(row["protocol"], {"TCP", "UDP"} | {f"SOCKET_{i}" for i in range(10)})


if __name__ == "__main__":
    unittest.main()
