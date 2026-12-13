from __future__ import annotations

import argparse
import csv
import json
import signal
import sys
import threading
from pathlib import Path
from typing import Any

from . import __version__
from .config import default_data_dir, ensure_private_dir
from .dashboard import DashboardServer
from .detector import activate_live_version, list_live_versions, load_live_models, train_live
from .monitor import LiveMonitor
from .schema import FEATURE_COLUMNS
from .store import Store


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="sentinel-live", description="SENTINEL AI live local network and behavior monitor")
    p.add_argument("--data-dir", type=Path, default=default_data_dir(), help="private local state directory")
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("init", help="initialize local SQLite database")
    monitor = sub.add_parser("monitor", help="start live connection monitoring and localhost dashboard")
    monitor.add_argument("--poll", type=float, default=2.0, help="socket-table polling interval in seconds (minimum 1)")
    monitor.add_argument("--window", type=int, default=60, help="rolling behavioral window in seconds")
    monitor.add_argument("--emit", type=int, default=10, help="feature-window emission interval in seconds")
    monitor.add_argument("--port", type=int, default=8765, help="localhost dashboard port")
    monitor.add_argument("--no-dashboard", action="store_true")
    monitor.add_argument("--no-notifications", action="store_true")
    monitor.add_argument("--retention-days", type=int, default=90, help="retention for events and unapproved windows (1..3650)")
    train = sub.add_parser("train", help="train live models from explicitly approved baseline windows")
    train.add_argument("--confirm-reviewed", action="store_true", help="confirm that approved windows have been reviewed as normal")
    train.add_argument("--min-rows", type=int, default=200)
    train.add_argument("--target-fpr", type=float, default=0.01)
    exp = sub.add_parser("export-approved", help="export only user-approved normal windows to CSV")
    exp.add_argument("--output", type=Path, required=True)
    sub.add_parser("status", help="show runtime and model status")
    sub.add_parser("events", help="show the latest security events")
    sub.add_parser("versions", help="list trained live model versions")
    rollback = sub.add_parser("rollback", help="activate a previously trained live model version")
    rollback.add_argument("--version", required=True)
    return p


def _status(store: Store, data_dir: Path) -> dict[str, Any]:
    models, manifest = load_live_models(data_dir / "models" / "live")
    return {
        "version": __version__,
        "data_dir": str(data_dir),
        "counts": store.counts(),
        "model_active": bool(models),
        "model_version": manifest.get("version") if manifest else None,
        "model_training_rows": manifest.get("training_rows") if manifest else 0,
        "runtime": store.runtime(),
    }


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    data_dir: Path = args.data_dir.expanduser().resolve()
    ensure_private_dir(data_dir)
    store = Store(data_dir / "sentinel.sqlite3")

    if args.command == "init":
        print(f"SENTINEL database initialized: {data_dir / 'sentinel.sqlite3'}")
        print("No network changes were made.")
        return 0

    if args.command == "status":
        print(json.dumps(_status(store, data_dir), indent=2))
        return 0

    if args.command == "events":
        for item in store.list_rows("events", 30):
            print(f"{item['ts']} [{item['severity']}] {item['title']} — {item['summary']}")
        return 0

    if args.command == "versions":
        versions = list_live_versions(data_dir / "models" / "live")
        if not versions:
            print("No live model versions. Review and approve baseline windows, then run train.")
        for item in versions:
            marker = "CURRENT" if item["current"] else "       "
            print(f"{marker} {item['version']} rows={item['training_rows']} source={item['training_source']}")
        return 0

    if args.command == "rollback":
        try:
            manifest = activate_live_version(data_dir / "models" / "live", args.version)
        except (ValueError, OSError, KeyError, json.JSONDecodeError) as exc:
            print(f"Rollback failed: {exc}", file=sys.stderr)
            return 2
        print(f"Activated {manifest['version']}. Restart the monitor to load it.")
        return 0

    if args.command == "export-approved":
        rows = store.approved_feature_rows()
        if not rows:
            print("No approved feature windows to export.", file=sys.stderr)
            return 2
        args.output.parent.mkdir(parents=True, exist_ok=True)
        columns = ["application", *FEATURE_COLUMNS]
        with args.output.open("w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=columns)
            writer.writeheader()
            writer.writerows(rows)
        args.output.chmod(0o600)
        print(f"Exported {len(rows)} approved rows to {args.output}")
        return 0

    if args.command == "train":
        if not args.confirm_reviewed:
            print("Refusing to train. Review windows in the dashboard, then pass --confirm-reviewed.", file=sys.stderr)
            return 2
        if not 0.001 <= args.target_fpr <= 0.10:
            print("--target-fpr must be between 0.001 and 0.10", file=sys.stderr)
            return 2
        rows = store.approved_feature_rows()
        try:
            manifest = train_live(rows, data_dir / "models" / "live", min_rows=args.min_rows,
                                  target_fpr=args.target_fpr)
        except (ValueError, OSError) as exc:
            print(f"Training failed: {exc}", file=sys.stderr)
            return 2
        with store.connection() as con:
            con.execute("INSERT INTO model_state(singleton,version,created_at,training_rows,target_fpr,artifact_sha256) VALUES(1,?,?,?,?,?) ON CONFLICT(singleton) DO UPDATE SET version=excluded.version,created_at=excluded.created_at,training_rows=excluded.training_rows,target_fpr=excluded.target_fpr,artifact_sha256=excluded.artifact_sha256",
                        (manifest["version"], manifest["created_at"], manifest["training_rows"], manifest["target_false_positive_rate"], manifest["sha256"]))
        print(json.dumps(manifest, indent=2))
        print("Restart the monitor to load this newly trained model.")
        return 0

    if args.command == "monitor":
        if args.poll < 1:
            print("--poll must be at least 1 second", file=sys.stderr)
            return 2
        if not 1 <= args.retention_days <= 3650:
            print("--retention-days must be between 1 and 3650", file=sys.stderr)
            return 2
        if not 1024 <= args.port <= 65535:
            print("--port must be between 1024 and 65535", file=sys.stderr)
            return 2
        live = LiveMonitor(store, data_dir, poll_seconds=args.poll, window_seconds=args.window,
                           emit_seconds=args.emit, notifications=not args.no_notifications,
                           retention_days=args.retention_days)
        server = None
        if not args.no_dashboard:
            server = DashboardServer(store, live.snapshot_state, port=args.port)
            live.state["dashboard_url"] = f"http://127.0.0.1:{args.port}"
        worker = threading.Thread(target=live.run, name="sentinel-monitor", daemon=True)
        worker.start()
        if server:
            print(f"SENTINEL AI {__version__} monitoring started.")
            print(f"Dashboard: http://127.0.0.1:{args.port}")
        else:
            print(f"SENTINEL AI {__version__} monitoring started without dashboard.")
        print(f"Data directory: {data_dir}")
        print("Press Ctrl+C to stop. This monitor observes socket metadata; it does not block traffic.")
        try:
            if server:
                server.serve_forever()
            else:
                while worker.is_alive(): worker.join(timeout=1)
        except KeyboardInterrupt:
            print("\nStopping SENTINEL...")
        finally:
            live.stop()
            worker.join(timeout=5)
            if server: server.shutdown()
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
