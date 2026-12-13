from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Any

from .schema import FEATURE_COLUMNS
from .addressing import is_loopback_row


@dataclass
class ConnectionStart:
    ts: float
    destination: str | None
    destination_port: int | None
    direction: str
    status: str
    new_destination: bool


class WindowBuilder:
    """Build rolling per-process-name feature windows from observed sockets."""
    def __init__(self, window_seconds: int = 60):
        self.window_seconds = window_seconds
        self.starts: dict[str, deque[ConnectionStart]] = defaultdict(deque)

    def record_start(self, application: str, item: dict[str, Any], *, now: float, new_destination: bool) -> None:
        if is_loopback_row(item):
            return
        self.starts[application].append(ConnectionStart(
            ts=now,
            destination=item.get("remote_ip"),
            destination_port=item.get("remote_port"),
            direction=item.get("direction", "UNKNOWN"),
            status=item.get("status", "UNKNOWN"),
            new_destination=new_destination,
        ))

    def build(self, application: str, current_rows: list[dict[str, Any]], *, now: float) -> dict[str, float] | None:
        queue = self.starts[application]
        cutoff = now - self.window_seconds
        while queue and queue[0].ts < cutoff:
            queue.popleft()

        recent = list(queue)
        # Defense in depth: callers should already receive filtered telemetry,
        # but feature extraction must never learn from localhost sockets.
        current_rows = [r for r in current_rows if not is_loopback_row(r)]
        remote_current = [r for r in current_rows if r.get("remote_ip")]
        listeners = [r for r in current_rows if r.get("direction") in {"LISTENING", "BOUND"}]
        destinations = {r["remote_ip"] for r in remote_current}
        destinations.update(x.destination for x in recent if x.destination)
        ports = {x.destination_port for x in recent if x.destination_port is not None}
        features = {
            "connection_count": float(len(recent)),
            "unique_destinations": float(len(destinations)),
            "unique_destination_ports": float(len(ports)),
            "pending_connections": float(sum(1 for r in remote_current if r.get("status") == "SYN_SENT")),
            "new_destinations": float(len({x.destination for x in recent if x.new_destination and x.destination})),
            "established_connections": float(sum(1 for r in remote_current if r.get("status") == "ESTABLISHED")),
            "bound_sockets": float(len(listeners)),
            "outbound_connections": float(sum(1 for x in recent if x.direction == "OUTBOUND")),
            "inbound_connections": float(sum(1 for x in recent if x.direction == "INBOUND")),
        }
        if not recent and not remote_current and not listeners:
            return None
        return {key: features[key] for key in FEATURE_COLUMNS}
