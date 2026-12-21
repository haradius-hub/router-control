#!/usr/bin/env python3
"""Minimal fail-closed Unix-socket broker (read-only metrics phase).

The service must run as root. Client identity is obtained exclusively from
SO_PEERCRED; request data can never supply or override a UID.
"""
from __future__ import annotations

import json
import grp
import os
import socket
import stat
import struct
from pathlib import Path
from typing import Callable

from lib.monitoring_exporter import collect_metrics
from lib.broker_readonly import collect_status, collect_diagnostics
from lib.privileged_broker import authorize_action

DEFAULT_SOCKET = "/run/router-control/broker.sock"
MAX_REQUEST_BYTES = 4096
READ_ONLY_ACTIONS = frozenset({"metrics", "status", "diagnostics"})
TRANSPORT_GROUP = "router-control-broker"


def peer_uid(client: socket.socket) -> int:
    """Return the kernel-authenticated UID of a connected Unix peer."""
    if not hasattr(socket, "SO_PEERCRED"):
        raise OSError("SO_PEERCRED není na tomto systému dostupné")
    raw = client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    if len(raw) != struct.calcsize("3i"):
        raise OSError("Neplatná délka SO_PEERCRED")
    _pid, uid, _gid = struct.unpack("3i", raw)
    if uid < 0:
        raise OSError("Neplatné UID klienta")
    return uid


def process_request(
    payload: bytes,
    uid: int,
    *,
    metrics_provider: Callable[[], str] = collect_metrics,
    status_provider: Callable[[], str] = collect_status,
    diagnostics_provider: Callable[[], str] = collect_diagnostics,
) -> dict[str, object]:
    """Validate and process one bounded JSON request for a trusted peer UID."""
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_REQUEST_BYTES:
        return {"ok": False, "error": "invalid_request_size"}
    try:
        request = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return {"ok": False, "error": "invalid_json"}
    if not isinstance(request, dict) or set(request) != {"action"}:
        return {"ok": False, "error": "invalid_request"}
    action = request["action"]
    if not isinstance(action, str):
        return {"ok": False, "error": "invalid_action"}
    if action not in READ_ONLY_ACTIONS:
        return {"ok": False, "error": "action_not_available"}
    decision = authorize_action(action, uid=uid)
    if not decision.get("authorized"):
        return {"ok": False, "error": "permission_denied"}
    try:
        providers = {"metrics": metrics_provider, "status": status_provider, "diagnostics": diagnostics_provider}
        result = providers[action]()
    except Exception:
        return {"ok": False, "error": "operation_failed"}
    if not isinstance(result, str):
        return {"ok": False, "error": "operation_failed"}
    return {"ok": True, "result": result}


def _prepare_socket_parent(path: Path) -> None:
    parent = path.parent
    try:
        parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        info = parent.lstat()
    except OSError as exc:
        raise RuntimeError(f"Nelze připravit adresář socketu: {exc}") from exc
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise RuntimeError("Adresář socketu musí být skutečný root-owned adresář bez zápisu pro group/other")


def handle_client(
    client: socket.socket,
    *,
    metrics_provider: Callable[[], str] = collect_metrics,
    status_provider: Callable[[], str] = collect_status,
    diagnostics_provider: Callable[[], str] = collect_diagnostics,
) -> None:
    """Handle one newline-delimited request on an already accepted socket."""
    try:
        uid = peer_uid(client)
        client.settimeout(2.0)
        chunks = bytearray()
        while b"\n" not in chunks and len(chunks) <= MAX_REQUEST_BYTES:
            chunk = client.recv(min(1024, MAX_REQUEST_BYTES + 1 - len(chunks)))
            if not chunk:
                break
            chunks.extend(chunk)
        if (
            len(chunks) > MAX_REQUEST_BYTES
            or b"\n" not in chunks
            or chunks.count(b"\n") != 1
            or not chunks.endswith(b"\n")
        ):
            response = {"ok": False, "error": "invalid_request"}
        else:
            response = process_request(
                bytes(chunks[:-1]), uid, metrics_provider=metrics_provider,
                status_provider=status_provider, diagnostics_provider=diagnostics_provider,
            )
    except (OSError, ValueError):
        response = {"ok": False, "error": "peer_unavailable"}
    encoded = (
        json.dumps(response, ensure_ascii=False, separators=(",", ":")) + "\n"
    ).encode("utf-8")
    try:
        client.sendall(encoded)
    except OSError:
        pass


def serve_forever(socket_path: str = DEFAULT_SOCKET) -> None:
    """Serve one request per connection; no shell or arbitrary command dispatch."""
    if os.geteuid() != 0:
        raise PermissionError("Privilegovaný broker musí běžet jako root")
    path = Path(socket_path)
    if not path.is_absolute():
        raise ValueError("Cesta Unix socketu musí být absolutní")
    _prepare_socket_parent(path)
    try:
        existing = path.lstat()
    except FileNotFoundError:
        existing = None
    if existing is not None:
        if not stat.S_ISSOCK(existing.st_mode) or existing.st_uid != 0:
            raise RuntimeError("Cílová cesta existuje a není root-owned Unix socket; odmítám ji odstranit")
        path.unlink()

    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    bound_identity = None
    try:
        server.bind(str(path))
        info = path.lstat()
        bound_identity = (info.st_dev, info.st_ino)
        try:
            transport_gid = grp.getgrnam(TRANSPORT_GROUP).gr_gid
        except KeyError as exc:
            raise RuntimeError(
                f"Chybí systémová skupina {TRANSPORT_GROUP}; nejprve přiřaďte uživateli roli."
            ) from exc
        os.chown(path, 0, transport_gid)
        os.chmod(path, 0o660)
        info = path.lstat()
        bound_identity = (info.st_dev, info.st_ino)
        server.listen(16)
        while True:
            client, _ = server.accept()
            with client:
                handle_client(client)
    finally:
        server.close()
        if bound_identity is not None:
            try:
                current = path.lstat()
                if (current.st_dev, current.st_ino) == bound_identity and stat.S_ISSOCK(current.st_mode):
                    path.unlink()
            except FileNotFoundError:
                pass


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--socket", default=DEFAULT_SOCKET)
    args = parser.parse_args()
    serve_forever(args.socket)
