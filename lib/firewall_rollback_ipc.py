"""Strict, non-authorizing IPC request decoder for the future rollback check process.

This module only validates a bounded check-only request. It does not open files,
acquire privileges, invoke nftables, or authorize firewall mutation.
"""
from __future__ import annotations

import json
import math
import uuid
from typing import Any, Callable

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

DEFAULT_IPC_TIMEOUT_SECONDS = 5.0
MAX_IPC_TIMEOUT_SECONDS = 30.0


def handle_check_only_connection(
    client: Any,
    *,
    snapshot_directory: str,
    watchdog_directory: str,
    expected_uid: int = 0,
    expected_gid: int | None = 0,
    timeout: float = DEFAULT_IPC_TIMEOUT_SECONDS,
    worker: Callable[..., dict[str, Any]] | None = None,
) -> None:
    """Handle one accepted AF_UNIX client connection in check-only mode.

    The caller owns accept(), socket-path lifecycle and closing the connection.
    Directories and identity policy are trusted local configuration, never
    request fields. Any error closes the protocol by raising; no diagnostic
    response is sent to an untrusted peer.
    """
    import socket

    if getattr(client, "family", None) != socket.AF_UNIX:
        raise FirewallRollbackIPCError("IPC přijímá pouze AF_UNIX spojení.")
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(float(timeout))
        or timeout <= 0
        or timeout > MAX_IPC_TIMEOUT_SECONDS
    ):
        raise FirewallRollbackIPCError("Timeout IPC spojení není platný.")
    try:
        client.settimeout(float(timeout))
    except (OSError, AttributeError, TypeError, ValueError) as exc:
        raise FirewallRollbackIPCError("Nelze nastavit timeout IPC spojení.") from exc

    credentials = read_unix_peer_credentials(client)
    authorize_unix_peer(
        credentials, expected_uid=expected_uid, expected_gid=expected_gid
    )
    request = decode_check_request(receive_ipc_frame(client))

    if worker is None:
        # The production path always uses a bounded child process. The optional
        # callable remains only as an explicit dependency-injection seam for
        # unit tests; it is never selected from IPC request data.
        from lib.firewall_rollback_supervisor import (
            run_isolated_firewall_rollback_worker_check,
        )
        worker = run_isolated_firewall_rollback_worker_check

    try:
        report = worker(
            snapshot_directory,
            watchdog_directory,
            transaction_id=request["transaction_id"],
            expected_uid=expected_uid,
        )
    except Exception as exc:
        raise FirewallRollbackIPCError(
            "Check-only worker selhal; IPC spojení bude ukončeno."
        ) from exc

    if (
        not isinstance(report, dict)
        or report.get("transaction_id") != request["transaction_id"]
        or report.get("worker_mode") != "check_only"
        or report.get("progress_phase") != "CHECK_ONLY_VERIFIED"
        or report.get("preflight_verified") is not True
        or report.get("journal_changed") is not False
        or report.get("nftables_mutated") is not False
        or report.get("rollback_allowed") is not False
        or report.get("application_allowed") is not False
        or report.get("worker_ready") is not False
    ):
        raise FirewallRollbackIPCError(
            "Worker nevrátil platný check-only výsledek; IPC spojení bude ukončeno."
        )

    response = encode_check_response(
        request["transaction_id"], status="verified"
    )
    send_ipc_frame(client, response)


def validate_systemd_unix_listener(
    listener: Any, *, expected_path: str
) -> None:
    """Validate an already-open systemd-activated AF_UNIX stream listener.

    This does not discover or open file descriptors and does not accept clients.
    The caller must obtain the descriptor from systemd's LISTEN_* contract,
    duplicate it safely, and close its own descriptor when finished.
    """
    import socket

    if not isinstance(expected_path, str) or not expected_path.startswith("/"):
        raise FirewallRollbackIPCError("Cesta IPC socketu musí být absolutní.")
    if "\x00" in expected_path:
        raise FirewallRollbackIPCError("Cesta IPC socketu obsahuje neplatný znak.")
    if getattr(listener, "family", None) != socket.AF_UNIX:
        raise FirewallRollbackIPCError("Systemd descriptor není AF_UNIX socket.")
    try:
        socket_type = listener.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE)
        accepting = listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)
        actual_path = listener.getsockname()
    except (OSError, AttributeError, TypeError, ValueError) as exc:
        raise FirewallRollbackIPCError(
            "Nelze ověřit systemd IPC listener."
        ) from exc
    if socket_type != socket.SOCK_STREAM or accepting != 1:
        raise FirewallRollbackIPCError(
            "Systemd IPC descriptor není naslouchající stream socket."
        )
    if isinstance(actual_path, bytes):
        try:
            actual_path = actual_path.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise FirewallRollbackIPCError(
                "Cesta systemd IPC socketu není platné UTF-8."
            ) from exc
    if actual_path != expected_path:
        raise FirewallRollbackIPCError(
            "Systemd IPC listener neodpovídá pevně očekávané cestě."
        )



def validate_systemd_socket_path(
    socket_path: str,
    *,
    expected_uid: int = 0,
    expected_gid: int = 0,
    directory_mode: int = 0o700,
    socket_mode: int = 0o600,
) -> None:
    """Verify an existing systemd Unix socket and its immediate parent safely.

    This is inspection only: it never creates, chmods, chowns, unlinks or
    replaces either path. Both entries are inspected with lstat semantics so
    symlinks are rejected rather than followed.
    """
    import os
    import stat

    if not isinstance(socket_path, str) or not socket_path.startswith("/"):
        raise FirewallRollbackIPCError("Cesta IPC socketu musí být absolutní.")
    if "\x00" in socket_path:
        raise FirewallRollbackIPCError("Cesta IPC socketu obsahuje neplatný znak.")
    if (
        type(expected_uid) is not int or expected_uid < 0
        or type(expected_gid) is not int or expected_gid < 0
        or type(directory_mode) is not int or directory_mode < 0
        or type(socket_mode) is not int or socket_mode < 0
    ):
        raise FirewallRollbackIPCError("Očekávaná oprávnění IPC cesty nejsou platná.")

    normalized_path = os.path.normpath(socket_path)
    if normalized_path != socket_path or socket_path == "/":
        raise FirewallRollbackIPCError("Cesta IPC socketu musí být kanonická.")
    parent = os.path.dirname(socket_path)
    if not parent or parent == socket_path:
        raise FirewallRollbackIPCError("Adresář IPC socketu není platný.")

    # Walk from / using held directory descriptors. O_NOFOLLOW prevents a
    # component from being replaced by a symlink between path lookups; dir_fd
    # keeps each subsequent lookup anchored to the directory already opened.
    required_flags = ("O_DIRECTORY", "O_NOFOLLOW")
    if any(not hasattr(os, flag) for flag in required_flags):
        raise FirewallRollbackIPCError(
            "Bezpečné procházení IPC cesty není na tomto systému podporováno."
        )
    directory_flags = (
        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        | getattr(os, "O_CLOEXEC", 0)
    )
    components = [part for part in parent.split(os.sep) if part]
    socket_name = os.path.basename(socket_path)
    directory_fd = -1
    try:
        directory_fd = os.open(os.sep, directory_flags)
        for component in components:
            next_fd = os.open(component, directory_flags, dir_fd=directory_fd)
            try:
                component_info = os.fstat(next_fd)
                if not stat.S_ISDIR(component_info.st_mode):
                    raise FirewallRollbackIPCError(
                        "Každá část cesty IPC socketu musí být skutečný adresář."
                    )
            except Exception:
                os.close(next_fd)
                raise
            os.close(directory_fd)
            directory_fd = next_fd

        directory_info = os.fstat(directory_fd)
        socket_info = os.stat(
            socket_name, dir_fd=directory_fd, follow_symlinks=False
        )
    except FirewallRollbackIPCError:
        raise
    except OSError as exc:
        raise FirewallRollbackIPCError(
            "IPC adresář nebo socket neexistuje či není přístupný."
        ) from exc
    finally:
        if directory_fd >= 0:
            os.close(directory_fd)
    if (
        directory_info.st_uid != expected_uid
        or directory_info.st_gid != expected_gid
        or stat.S_IMODE(directory_info.st_mode) != directory_mode
    ):
        raise FirewallRollbackIPCError("Vlastník nebo oprávnění IPC adresáře neodpovídají politice.")
    if stat.S_ISLNK(socket_info.st_mode) or not stat.S_ISSOCK(socket_info.st_mode):
        raise FirewallRollbackIPCError("IPC cesta musí být skutečný Unix socket, nikoli symlink.")
    if (
        socket_info.st_uid != expected_uid
        or socket_info.st_gid != expected_gid
        or stat.S_IMODE(socket_info.st_mode) != socket_mode
    ):
        raise FirewallRollbackIPCError("Vlastník nebo oprávnění IPC socketu neodpovídají politice.")

def validate_systemd_activation_environment(
    environ: Any,
    *,
    expected_pid: int,
    expected_fd_count: int = 1,
    expected_fd_name: str | None = None,
) -> int:
    """Validate systemd socket-activation metadata and return its first FD.

    systemd assigns activated descriptors starting at FD 3. This helper only
    validates metadata; it never opens, duplicates, closes or trusts a
    descriptor. The caller must separately wrap FD 3 and validate the actual
    AF_UNIX listener with validate_systemd_unix_listener().
    """
    if not isinstance(environ, dict):
        raise FirewallRollbackIPCError("Systemd activation environment není platná.")
    if type(expected_pid) is not int or expected_pid <= 0:
        raise FirewallRollbackIPCError("Očekávané PID služby není platné.")
    if type(expected_fd_count) is not int or expected_fd_count != 1:
        raise FirewallRollbackIPCError("Je povolen právě jeden systemd socket descriptor.")

    pid_value = environ.get("LISTEN_PID")
    count_value = environ.get("LISTEN_FDS")
    if not isinstance(pid_value, str) or not pid_value.isascii() or not pid_value.isdigit():
        raise FirewallRollbackIPCError("LISTEN_PID není platné.")
    if not isinstance(count_value, str) or not count_value.isascii() or not count_value.isdigit():
        raise FirewallRollbackIPCError("LISTEN_FDS není platné.")
    # systemd emits canonical decimal values. Exact comparison avoids
    # converting attacker-controlled, arbitrarily long digit strings to int
    # (and rejects ambiguous leading-zero spellings).
    if pid_value != str(expected_pid):
        raise FirewallRollbackIPCError("Systemd descriptor nepatří tomuto procesu.")
    if count_value != str(expected_fd_count):
        raise FirewallRollbackIPCError("Počet systemd socket descriptorů není povolen.")

    names = environ.get("LISTEN_FDNAMES")
    if expected_fd_name is not None:
        if not isinstance(expected_fd_name, str) or not expected_fd_name or ":" in expected_fd_name:
            raise FirewallRollbackIPCError("Očekávané jméno systemd descriptoru není platné.")
        if names != expected_fd_name:
            raise FirewallRollbackIPCError("Jméno systemd socket descriptoru neodpovídá.")
    elif names not in (None, ""):
        if not isinstance(names, str) or names.count(":") != 0:
            raise FirewallRollbackIPCError("Systemd vrátil nejednoznačná jména descriptorů.")
    return 3



def acquire_systemd_unix_listener(
    *,
    expected_path: str,
    environ: Any = None,
    expected_pid: int | None = None,
    expected_fd_name: str | None = None,
) -> Any:
    """Duplicate and validate the single systemd-activated Unix listener.

    The systemd-provided descriptor remains owned by the service manager;
    socket.fromfd() creates a duplicate owned by this process. The duplicate
    is closed on every validation failure. No fallback socket is created.
    """
    import os
    import socket

    if environ is None:
        environ = os.environ
    if expected_pid is None:
        expected_pid = os.getpid()
    descriptor = validate_systemd_activation_environment(
        environ,
        expected_pid=expected_pid,
        expected_fd_count=1,
        expected_fd_name=expected_fd_name,
    )
    try:
        listener = socket.fromfd(
            descriptor, socket.AF_UNIX, socket.SOCK_STREAM
        )
    except (OSError, TypeError, ValueError) as exc:
        raise FirewallRollbackIPCError(
            "Nelze převzít systemd IPC descriptor."
        ) from exc
    try:
        validate_systemd_unix_listener(
            listener, expected_path=expected_path
        )
    except Exception:
        try:
            listener.close()
        except OSError:
            pass
        raise
    return listener

def serve_check_only_listener(
    listener: Any,
    *,
    snapshot_directory: str,
    watchdog_directory: str,
    stop_event: Any,
    expected_uid: int = 0,
    expected_gid: int | None = 0,
    connection_timeout: float = DEFAULT_IPC_TIMEOUT_SECONDS,
    accept_timeout: float = 0.5,
    worker: Callable[..., dict[str, Any]] | None = None,
) -> int:
    """Serve bounded, sequential check-only requests until stop_event is set.

    The caller owns the activated listener and must close it after this
    function returns. One client is handled at a time, so concurrency is
    explicitly bounded to one without a thread pool or unbounded queue.
    Individual client failures are isolated. The finite accept timeout lets
    the loop observe a graceful stop request.
    """
    import socket

    if getattr(listener, "family", None) != socket.AF_UNIX:
        raise FirewallRollbackIPCError("IPC listener musí být AF_UNIX.")
    try:
        if listener.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_STREAM:
            raise FirewallRollbackIPCError("IPC listener musí být stream socket.")
        if listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) != 1:
            raise FirewallRollbackIPCError("IPC socket nenaslouchá.")
    except (OSError, AttributeError, TypeError, ValueError) as exc:
        raise FirewallRollbackIPCError("Nelze ověřit IPC listener.") from exc

    if not callable(getattr(stop_event, "is_set", None)):
        raise FirewallRollbackIPCError("Stop event nemá podporované rozhraní.")
    if (
        isinstance(accept_timeout, bool)
        or not isinstance(accept_timeout, (int, float))
        or not math.isfinite(float(accept_timeout))
        or accept_timeout <= 0
        or accept_timeout > 5.0
    ):
        raise FirewallRollbackIPCError("Accept timeout IPC služby není platný.")
    if (
        isinstance(connection_timeout, bool)
        or not isinstance(connection_timeout, (int, float))
        or not math.isfinite(float(connection_timeout))
        or connection_timeout <= 0
        or connection_timeout > MAX_IPC_TIMEOUT_SECONDS
    ):
        raise FirewallRollbackIPCError("Timeout IPC spojení není platný.")

    try:
        listener.settimeout(float(accept_timeout))
    except (OSError, AttributeError, TypeError, ValueError) as exc:
        raise FirewallRollbackIPCError("Nelze nastavit accept timeout IPC listeneru.") from exc

    handled = 0
    while not stop_event.is_set():
        try:
            client, _address = listener.accept()
        except socket.timeout:
            continue
        except OSError as exc:
            if stop_event.is_set():
                break
            raise FirewallRollbackIPCError("Přijetí IPC spojení selhalo.") from exc

        try:
            try:
                handle_check_only_connection(
                    client,
                    snapshot_directory=snapshot_directory,
                    watchdog_directory=watchdog_directory,
                    expected_uid=expected_uid,
                    expected_gid=expected_gid,
                    timeout=connection_timeout,
                    worker=worker,
                )
            except Exception:
                # A malformed or disconnected client must not terminate the
                # service. No diagnostic is sent over the IPC connection.
                pass
            finally:
                client.close()
            handled += 1
        except OSError:
            # Closing a broken client socket is isolated to that connection.
            handled += 1

    return handled
