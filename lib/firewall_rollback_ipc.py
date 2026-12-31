"""Strict, non-authorizing IPC request decoder for the future rollback check process.

This module only validates a bounded check-only request. It does not open files,
acquire privileges, invoke nftables, or authorize firewall mutation.
"""
from __future__ import annotations

import json
import uuid
from typing import Any

MAX_REQUEST_BYTES = 4096
_REQUEST_FIELDS = frozenset({"schema", "operation", "transaction_id"})


class FirewallRollbackIPCError(ValueError):
    """An IPC request is malformed, ambiguous, or outside the check-only scope."""


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise FirewallRollbackIPCError("IPC požadavek obsahuje duplicitní klíč.")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise FirewallRollbackIPCError("IPC požadavek obsahuje nepovolenou číselnou konstantu.")


def decode_check_request(payload: bytes) -> dict[str, Any]:
    """Decode exactly one bounded JSON check-only request.

    The protocol deliberately accepts no paths, commands, nftables batches,
    credentials, capability flags, or caller-selected modes.
    """
    if not isinstance(payload, bytes) or not payload:
        raise FirewallRollbackIPCError("IPC požadavek musí být neprázdný byte stream.")
    if len(payload) > MAX_REQUEST_BYTES:
        raise FirewallRollbackIPCError("IPC požadavek překračuje maximální velikost.")

    try:
        request = json.loads(
            payload.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except FirewallRollbackIPCError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise FirewallRollbackIPCError("IPC požadavek není platný UTF-8 JSON.") from exc

    if not isinstance(request, dict) or set(request) != _REQUEST_FIELDS:
        raise FirewallRollbackIPCError("IPC požadavek nemá přesně povolená pole.")
    if type(request["schema"]) is not int or request["schema"] != 1:
        raise FirewallRollbackIPCError("Verze IPC protokolu není podporována.")
    if request["operation"] != "check_only":
        raise FirewallRollbackIPCError("IPC operace není povolená.")
    transaction_id = request["transaction_id"]
    if not isinstance(transaction_id, str):
        raise FirewallRollbackIPCError("ID transakce v IPC požadavku není platné.")
    try:
        normalized = str(uuid.UUID(transaction_id))
    except (ValueError, TypeError, AttributeError) as exc:
        raise FirewallRollbackIPCError("ID transakce v IPC požadavku není platné.") from exc
    if normalized != transaction_id:
        raise FirewallRollbackIPCError("ID transakce v IPC požadavku není kanonické.")

    return {
        "schema": 1,
        "operation": "check_only",
        "transaction_id": normalized,
    }


_RESPONSE_FIELDS = frozenset({"schema", "operation", "transaction_id", "status"})


def encode_check_response(
    transaction_id: str, *, status: str
) -> bytes:
    """Encode a minimal, non-sensitive check-only response envelope."""
    if not isinstance(transaction_id, str):
        raise FirewallRollbackIPCError("ID transakce v IPC odpovědi není platné.")
    try:
        normalized = str(uuid.UUID(transaction_id))
    except (ValueError, TypeError, AttributeError) as exc:
        raise FirewallRollbackIPCError("ID transakce v IPC odpovědi není platné.") from exc
    if normalized != transaction_id:
        raise FirewallRollbackIPCError("ID transakce v IPC odpovědi není kanonické.")
    if not isinstance(status, str) or status not in {"verified", "failed_locked"}:
        raise FirewallRollbackIPCError("Stav IPC odpovědi není povolen.")
    payload = json.dumps(
        {
            "schema": 1,
            "operation": "check_only_result",
            "transaction_id": normalized,
            "status": status,
        },
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")
    if len(payload) > MAX_REQUEST_BYTES:
        raise FirewallRollbackIPCError("IPC odpověď překračuje maximální velikost.")
    return payload


def decode_check_response(payload: bytes) -> dict[str, Any]:
    """Decode an exact, bounded response without accepting diagnostic details."""
    if not isinstance(payload, bytes) or not payload:
        raise FirewallRollbackIPCError("IPC odpověď musí být neprázdný byte stream.")
    if len(payload) > MAX_REQUEST_BYTES:
        raise FirewallRollbackIPCError("IPC odpověď překračuje maximální velikost.")
    try:
        response = json.loads(
            payload.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except FirewallRollbackIPCError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise FirewallRollbackIPCError("IPC odpověď není platný UTF-8 JSON.") from exc
    if not isinstance(response, dict) or set(response) != _RESPONSE_FIELDS:
        raise FirewallRollbackIPCError("IPC odpověď nemá přesně povolená pole.")
    if type(response["schema"]) is not int or response["schema"] != 1:
        raise FirewallRollbackIPCError("Verze IPC odpovědi není podporována.")
    if response["operation"] != "check_only_result":
        raise FirewallRollbackIPCError("IPC odpověď má nepovolenou operaci.")
    transaction_id = response["transaction_id"]
    if not isinstance(transaction_id, str):
        raise FirewallRollbackIPCError("ID transakce v IPC odpovědi není platné.")
    try:
        normalized = str(uuid.UUID(transaction_id))
    except (ValueError, TypeError, AttributeError) as exc:
        raise FirewallRollbackIPCError("ID transakce v IPC odpovědi není platné.") from exc
    if normalized != transaction_id:
        raise FirewallRollbackIPCError("ID transakce v IPC odpovědi není kanonické.")
    status = response["status"]
    if not isinstance(status, str) or status not in {"verified", "failed_locked"}:
        raise FirewallRollbackIPCError("Stav IPC odpovědi není povolen.")
    return {
        "schema": 1,
        "operation": "check_only_result",
        "transaction_id": normalized,
        "status": status,
    }


_FRAME_HEADER_BYTES = 4


def encode_ipc_frame(payload: bytes) -> bytes:
    """Prefix one bounded protocol payload with a 4-byte network-order length.

    This is framing only: callers must still decode and validate the payload
    with the operation-specific decoder. No socket or peer authorization is
    provided here.
    """
    if not isinstance(payload, bytes) or not payload:
        raise FirewallRollbackIPCError("IPC rámec musí obsahovat neprázdná data.")
    if len(payload) > MAX_REQUEST_BYTES:
        raise FirewallRollbackIPCError("IPC rámec překračuje maximální velikost.")
    return len(payload).to_bytes(_FRAME_HEADER_BYTES, "big") + payload


def decode_ipc_frame(frame: bytes) -> bytes:
    """Decode exactly one length-prefixed frame; reject truncation/trailing data."""
    if not isinstance(frame, bytes) or len(frame) < _FRAME_HEADER_BYTES:
        raise FirewallRollbackIPCError("IPC rámec nemá úplnou hlavičku.")
    declared_size = int.from_bytes(frame[:_FRAME_HEADER_BYTES], "big")
    if declared_size == 0 or declared_size > MAX_REQUEST_BYTES:
        raise FirewallRollbackIPCError("Délka IPC rámce není povolená.")
    if len(frame) != _FRAME_HEADER_BYTES + declared_size:
        raise FirewallRollbackIPCError("Délka IPC rámce neodpovídá hlavičce.")
    return frame[_FRAME_HEADER_BYTES:]


# Linux Unix-domain-socket peer credentials (struct ucred: pid, uid, gid).
def read_unix_peer_credentials(sock: Any) -> dict[str, int]:
    """Read kernel-authenticated SO_PEERCRED from an accepted Unix socket.

    This function does not authorize the peer; callers must compare the
    returned UID/GID against a locally configured policy. TCP is not accepted.
    """
    import socket
    import struct

    if not hasattr(socket, "SO_PEERCRED"):
        raise FirewallRollbackIPCError("SO_PEERCRED není na tomto systému podporováno.")
    try:
        raw = sock.getsockopt(
            socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")
        )
        if not isinstance(raw, (bytes, bytearray)) or len(raw) != struct.calcsize("3i"):
            raise FirewallRollbackIPCError("Kernel vrátil neplatné peer credentials.")
        pid, uid, gid = struct.unpack("3i", raw)
    except FirewallRollbackIPCError:
        raise
    except (OSError, TypeError, ValueError, struct.error) as exc:
        raise FirewallRollbackIPCError("Nelze ověřit identitu IPC protistrany.") from exc
    if pid <= 0 or uid < 0 or gid < 0:
        raise FirewallRollbackIPCError("Kernel vrátil neplatnou identitu IPC protistrany.")
    return {"pid": pid, "uid": uid, "gid": gid}


def authorize_unix_peer(
    credentials: Any, *, expected_uid: int, expected_gid: int | None = None
) -> dict[str, int]:
    """Apply an explicit local UID/GID allow policy to kernel peer credentials."""
    if (
        not isinstance(credentials, dict)
        or set(credentials) != {"pid", "uid", "gid"}
        or any(type(credentials[key]) is not int for key in ("pid", "uid", "gid"))
        or credentials["pid"] <= 0
        or credentials["uid"] < 0
        or credentials["gid"] < 0
    ):
        raise FirewallRollbackIPCError("Peer credentials nemají platný formát.")
    if type(expected_uid) is not int or expected_uid < 0:
        raise FirewallRollbackIPCError("Očekávané UID IPC protistrany není platné.")
    if expected_gid is not None and (type(expected_gid) is not int or expected_gid < 0):
        raise FirewallRollbackIPCError("Očekávané GID IPC protistrany není platné.")
    if credentials["uid"] != expected_uid:
        raise FirewallRollbackIPCError("UID IPC protistrany není povoleno.")
    if expected_gid is not None and credentials["gid"] != expected_gid:
        raise FirewallRollbackIPCError("GID IPC protistrany není povoleno.")
    return dict(credentials)

def _recv_exact(sock: Any, size: int) -> bytes:
    """Read exactly size bytes; EOF and socket errors fail closed."""
    if type(size) is not int or size < 0:
        raise FirewallRollbackIPCError("Požadovaná délka IPC čtení není platná.")
    chunks: list[bytes] = []
    remaining = size
    while remaining:
        try:
            chunk = sock.recv(remaining)
        except (OSError, TimeoutError) as exc:
            raise FirewallRollbackIPCError("Čtení IPC streamu selhalo nebo vypršel timeout.") from exc
        if not isinstance(chunk, (bytes, bytearray)) or not chunk:
            raise FirewallRollbackIPCError("IPC protistrana předčasně ukončila stream.")
        if len(chunk) > remaining:
            raise FirewallRollbackIPCError("IPC socket vrátil více dat, než bylo požadováno.")
        chunks.append(bytes(chunk))
        remaining -= len(chunk)
    return b"".join(chunks)


def receive_ipc_frame(sock: Any) -> bytes:
    """Receive one bounded frame from a connected stream socket.

    The caller must configure a finite socket timeout before calling this
    function. This helper never changes socket mode or timeout and never
    decodes/authorizes the operation-specific payload.
    """
    header = _recv_exact(sock, _FRAME_HEADER_BYTES)
    declared_size = int.from_bytes(header, "big")
    if declared_size == 0 or declared_size > MAX_REQUEST_BYTES:
        raise FirewallRollbackIPCError("Délka IPC rámce není povolená.")
    payload = _recv_exact(sock, declared_size)
    return decode_ipc_frame(header + payload)


def send_ipc_frame(sock: Any, payload: bytes) -> None:
    """Send one bounded frame, handling partial writes and zero-byte sends.

    The caller must configure a finite socket timeout before calling this
    function. No retry is attempted after a socket error or closed peer.
    """
    frame = encode_ipc_frame(payload)
    view = memoryview(frame)
    sent = 0
    while sent < len(view):
        try:
            count = sock.send(view[sent:])
        except (OSError, TimeoutError) as exc:
            raise FirewallRollbackIPCError("Zápis IPC streamu selhal nebo vypršel timeout.") from exc
        if type(count) is not int or count <= 0 or count > len(view) - sent:
            raise FirewallRollbackIPCError("IPC socket nedokázal dokončit zápis rámce.")
        sent += count

