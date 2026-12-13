"""Live Linux socket metadata collector using psutil.

This is a connection-table poller, not a packet sniffer. It cannot see payloads,
per-flow byte counters, DNS-over-HTTPS names, or connections shorter than the poll
interval. Process attribution is best-effort under the current user's permissions.
"""
from __future__ import annotations

import ipaddress
import socket
import time
from typing import Any

import psutil

from .addressing import is_loopback_ip


def _addr(value: Any) -> tuple[str | None, int | None]:
    if not value:
        return None, None
    try:
        return str(value.ip), int(value.port)
    except AttributeError:
        try:
            return str(value[0]), int(value[1])
        except (TypeError, ValueError, IndexError):
            return None, None


def _scope(ip: str) -> str:
    try:
        address = ipaddress.ip_address(ip.split("%", 1)[0])
        if address.is_loopback:
            return "LOOPBACK"
        if address.is_link_local:
            return "LINK_LOCAL"
        if address.is_private:
            return "PRIVATE_NETWORK"
        if address.is_multicast:
            return "MULTICAST"
        return "PUBLIC"
    except ValueError:
        return "UNPARSED"


class SocketCollector:
    def __init__(self) -> None:
        self._process_cache: dict[int, tuple[float, dict[str, Any]]] = {}
        self.last_visibility = "UNKNOWN"
        self.last_pid_coverage = 0.0
        self.last_loopback_filtered = 0

    def _process(self, pid: int | None) -> dict[str, Any]:
        if pid is None:
            return {"pid": None, "process_start": None, "process_name": "unknown", "executable": None}
        now = time.monotonic()
        cached = self._process_cache.get(pid)
        if cached and now - cached[0] < 5:
            return cached[1]
        try:
            proc = psutil.Process(pid)
            start = proc.create_time()
            data = {
                "pid": pid,
                "process_start": start,
                "process_name": proc.name() or f"pid-{pid}",
                "executable": proc.exe() or None,
            }
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
            data = {"pid": pid, "process_start": None, "process_name": f"pid-{pid}", "executable": None}
        self._process_cache[pid] = (now, data)
        return data

    def collect(self) -> list[dict[str, Any]]:
        try:
            raw = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, PermissionError) as exc:
            self.last_visibility = f"ERROR: {exc}"
            return []
        except OSError as exc:
            self.last_visibility = f"ERROR: {exc}"
            return []

        # Build listener context only from non-loopback sockets. Loopback sockets
        # are excluded entirely, so they cannot affect connection counts, process
        # baselines, destination history, trust decisions, or alerts.
        listener_ports: set[tuple[int | None, int | None]] = set()
        loopback_filtered = 0
        for conn in raw:
            local_ip, local_port = _addr(conn.laddr)
            remote_ip, _ = _addr(conn.raddr)
            if is_loopback_ip(local_ip) or is_loopback_ip(remote_ip):
                loopback_filtered += 1
                continue
            if conn.status == psutil.CONN_LISTEN:
                listener_ports.add((conn.pid, local_port))

        rows: list[dict[str, Any]] = []
        attributed = 0
        for conn in raw:
            local_ip, local_port = _addr(conn.laddr)
            remote_ip, remote_port = _addr(conn.raddr)
            if is_loopback_ip(local_ip) or is_loopback_ip(remote_ip):
                continue
            protocol = "TCP" if conn.type == socket.SOCK_STREAM else "UDP" if conn.type == socket.SOCK_DGRAM else f"SOCKET_{conn.type}"
            process = self._process(conn.pid)
            if conn.pid is not None and not str(process["process_name"]).startswith("pid-"):
                attributed += 1
            if remote_ip is None:
                if conn.status == psutil.CONN_LISTEN:
                    direction = "LISTENING"
                elif protocol == "UDP":
                    direction = "BOUND"
                else:
                    direction = "LOCAL"
                scope = "LOCAL"
            elif (conn.pid, local_port) in listener_ports:
                direction = "INBOUND"
                scope = _scope(remote_ip)
            else:
                direction = "OUTBOUND"
                scope = _scope(remote_ip)

            # Do not include remote-less established placeholders as remote connections.
            key = "|".join([
                str(conn.pid or 0), str(process.get("process_start") or 0), protocol,
                str(local_ip or ""), str(local_port or 0), str(remote_ip or ""), str(remote_port or 0),
            ])
            rows.append({
                "connection_key": key,
                **process,
                "local_ip": local_ip,
                "local_port": local_port,
                "remote_ip": remote_ip,
                "remote_port": remote_port,
                "protocol": protocol,
                "status": conn.status or "UNKNOWN",
                "direction": direction,
                "scope": scope,
            })

        self.last_loopback_filtered = loopback_filtered
        self.last_pid_coverage = attributed / len(rows) if rows else 1.0
        if not rows and loopback_filtered:
            self.last_visibility = "ONLY_LOOPBACK_SOCKETS_SEEN"
        else:
            self.last_visibility = "FULL_FOR_VISIBLE_SOCKET_TABLE" if self.last_pid_coverage >= 0.95 else "PARTIAL_PROCESS_ATTRIBUTION"
        return rows
