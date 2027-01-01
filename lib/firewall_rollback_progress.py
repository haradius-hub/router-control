"""Durable, non-authorizing progress records for rollback worker checks.

Only check-only phases are supported. This store cannot record or authorize
nftables application, journal transitions, rollback completion, or recovery.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import stat
import uuid
from typing import Any

from lib.firewall_transaction_lock import (
    FirewallTransactionLockError,
    firewall_transaction_lock,
)

MAX_PROGRESS_BYTES = 8 * 1024
_ALLOWED_PHASES = frozenset({
    "CHECK_STARTED",
    "CHECK_ONLY_VERIFIED",
    "FAILED_LOCKED",
})
_ALLOWED_TRANSITIONS = {
    "CHECK_STARTED": frozenset({"CHECK_ONLY_VERIFIED", "FAILED_LOCKED"}),
    "CHECK_ONLY_VERIFIED": frozenset(),
    "FAILED_LOCKED": frozenset(),
}


class FirewallRollbackProgressError(RuntimeError):
    """Rollback progress evidence is missing, invalid, or changed."""


def _transaction_id(value: str) -> str:
    if not isinstance(value, str):
        raise FirewallRollbackProgressError("Neplatné ID rollback transakce.")
    try:
        normalized = str(uuid.UUID(value))
    except (ValueError, TypeError, AttributeError) as exc:
        raise FirewallRollbackProgressError(
            "Neplatné ID rollback transakce."
        ) from exc
    if normalized != value.lower():
        raise FirewallRollbackProgressError(
            "ID rollback transakce nemá kanonický formát."
        )
    return normalized


def _attempt_id(value: str) -> str:
    if not isinstance(value, str):
        raise FirewallRollbackProgressError("Neplatné ID pokusu workeru.")
    try:
        normalized = str(uuid.UUID(value))
    except (ValueError, TypeError, AttributeError) as exc:
        raise FirewallRollbackProgressError("Neplatné ID pokusu workeru.") from exc
    if normalized != value.lower():
        raise FirewallRollbackProgressError("ID pokusu workeru není kanonické.")
    return normalized


def _canonical_json(value: Any) -> bytes:
    try:
        return json.dumps(
            value, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise FirewallRollbackProgressError(
            "Progress záznam nelze bezpečně serializovat."
        ) from exc


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise FirewallRollbackProgressError(
                "Progress záznam obsahuje duplicitní JSON klíč."
            )
        result[key] = value
    return result


def _validate_record(record: Any) -> dict[str, Any]:
    if not isinstance(record, dict) or set(record) != {
        "schema", "transaction_id", "attempt_id", "phase", "sequence",
    }:
        raise FirewallRollbackProgressError(
            "Progress záznam nemá přesně očekávaná pole."
        )
    txid = _transaction_id(record["transaction_id"])
    attempt = _attempt_id(record["attempt_id"])
    phase = record["phase"]
    sequence = record["sequence"]
    if (
        type(record["schema"]) is not int or record["schema"] != 1
        or not isinstance(phase, str) or phase not in _ALLOWED_PHASES
        or type(sequence) is not int or sequence < 0
    ):
        raise FirewallRollbackProgressError("Progress záznam má neplatné hodnoty.")
    if (phase == "CHECK_STARTED" and sequence != 0) or (
        phase != "CHECK_STARTED" and sequence != 1
    ):
        raise FirewallRollbackProgressError("Progress sekvence není konzistentní.")
    return {
        "schema": 1,
        "transaction_id": txid,
        "attempt_id": attempt,
        "phase": phase,
        "sequence": sequence,
    }


def _encode(record: dict[str, Any]) -> bytes:
    validated = _validate_record(record)
    payload = _canonical_json(validated)
    envelope = {
        "record": validated,
        "sha256": hashlib.sha256(payload).hexdigest(),
    }
    encoded = _canonical_json(envelope) + b"\n"
    if len(encoded) > MAX_PROGRESS_BYTES:
        raise FirewallRollbackProgressError("Progress záznam je příliš velký.")
    return encoded


def _decode(data: bytes) -> dict[str, Any]:
    if not isinstance(data, bytes) or not data or len(data) > MAX_PROGRESS_BYTES:
        raise FirewallRollbackProgressError(
            "Progress záznam je prázdný, neplatný nebo příliš velký."
        )
    try:
        envelope = json.loads(
            data.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise FirewallRollbackProgressError(
            "Progress záznam není platný UTF-8 JSON."
        ) from exc
    if not isinstance(envelope, dict) or set(envelope) != {"record", "sha256"}:
        raise FirewallRollbackProgressError("Progress obálka má neplatná pole.")
    record = _validate_record(envelope["record"])
    digest = hashlib.sha256(_canonical_json(record)).hexdigest()
    if not isinstance(envelope["sha256"], str) or not hmac.compare_digest(
        envelope["sha256"], digest
    ):
        raise FirewallRollbackProgressError(
            "Kontrolní součet progress záznamu nesouhlasí."
        )
    return record


def _filename(txid: str) -> str:
    return f"rollback-progress-{txid}.json"


def _open_directory(directory: str, expected_uid: int) -> int:
    flags = (
        os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    try:
        fd = os.open(directory, flags)
    except OSError as exc:
        raise FirewallRollbackProgressError(
            f"Nelze bezpečně otevřít progress adresář: {exc}"
        ) from exc
    info = os.fstat(fd)
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != expected_uid
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        os.close(fd)
        raise FirewallRollbackProgressError(
            "Progress adresář musí mít očekávaného vlastníka a práva 0700."
        )
    return fd


def _read_at(directory_fd: int, filename: str, expected_uid: int) -> dict[str, Any]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(filename, flags, dir_fd=directory_fd)
    except OSError as exc:
        raise FirewallRollbackProgressError(
            f"Progress záznam nelze bezpečně otevřít: {exc}"
        ) from exc
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != expected_uid
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_nlink != 1
            or info.st_size > MAX_PROGRESS_BYTES
        ):
            raise FirewallRollbackProgressError(
                "Progress soubor má nebezpečný typ, vlastníka, práva nebo velikost."
            )
        data = handle.read(MAX_PROGRESS_BYTES + 1)
    return _decode(data)


def _publish(
    directory_fd: int, filename: str, data: bytes, *,
    create_only: bool,
) -> None:
    temporary = f".rollback-progress-{uuid.uuid4().hex}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = -1
    try:
        fd = os.open(temporary, flags, 0o600, dir_fd=directory_fd)
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb", closefd=True) as handle:
            fd = -1
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if create_only:
            os.link(
                temporary, filename, src_dir_fd=directory_fd,
                dst_dir_fd=directory_fd, follow_symlinks=False,
            )
            os.unlink(temporary, dir_fd=directory_fd)
        else:
            # The caller has already read and validated the existing inode
            # while holding the shared transaction lock.
            os.replace(
                temporary, filename,
                src_dir_fd=directory_fd, dst_dir_fd=directory_fd,
            )
        os.fsync(directory_fd)
    except FileExistsError as exc:
        raise FirewallRollbackProgressError(
            "Progress záznam pro tuto transakci již existuje."
        ) from exc
    except OSError as exc:
        raise FirewallRollbackProgressError(
            f"Atomický zápis progress záznamu selhal: {exc}"
        ) from exc
    finally:
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(temporary, dir_fd=directory_fd)
        except FileNotFoundError:
            pass


def _require_privilege(expected_uid: int) -> None:
    if type(expected_uid) is not int or expected_uid < 0:
        raise FirewallRollbackProgressError("Neplatné UID progress úložiště.")
    if os.geteuid() != expected_uid:
        raise FirewallRollbackProgressError(
            "Progress úložiště smí používat pouze očekávaný privilegovaný účet."
        )


def create_rollback_progress(
    directory: str, *, transaction_id: str, attempt_id: str | None = None,
    expected_uid: int = 0,
) -> dict[str, Any]:
    """Create the initial check-only attempt record; never authorizes mutation."""
    _require_privilege(expected_uid)
    txid = _transaction_id(transaction_id)
    attempt = _attempt_id(str(uuid.uuid4()) if attempt_id is None else attempt_id)
    record = {
        "schema": 1, "transaction_id": txid, "attempt_id": attempt,
        "phase": "CHECK_STARTED", "sequence": 0,
    }
    try:
        with firewall_transaction_lock(directory, expected_uid=expected_uid):
            directory_fd = _open_directory(directory, expected_uid)
            try:
                filename = _filename(txid)
                _publish(
                    directory_fd, filename, _encode(record), create_only=True,
                )
                if _read_at(directory_fd, filename, expected_uid) != record:
                    raise FirewallRollbackProgressError(
                        "Kontrolní čtení nového progress záznamu nesouhlasí."
                    )
            finally:
                os.close(directory_fd)
    except FirewallTransactionLockError as exc:
        raise FirewallRollbackProgressError(
            "Progress záznam nebyl vytvořen: transakční zámek není dostupný."
        ) from exc
    return record


def read_rollback_progress(
    directory: str, *, transaction_id: str, expected_uid: int = 0,
) -> dict[str, Any]:
    """Read and authenticate one transaction-bound progress record."""
    _require_privilege(expected_uid)
    txid = _transaction_id(transaction_id)
    try:
        with firewall_transaction_lock(directory, expected_uid=expected_uid):
            directory_fd = _open_directory(directory, expected_uid)
            try:
                record = _read_at(directory_fd, _filename(txid), expected_uid)
            finally:
                os.close(directory_fd)
    except FirewallTransactionLockError as exc:
        raise FirewallRollbackProgressError(
            "Progress záznam nelze přečíst: transakční zámek není dostupný."
        ) from exc
    if record["transaction_id"] != txid:
        raise FirewallRollbackProgressError("Progress záznam patří jiné transakci.")
    return record


def mark_check_only_progress_failed_after_child_exit(
    directory: str, *, transaction_id: str, expected_uid: int = 0,
) -> dict[str, Any] | None:
    """Close an orphaned CHECK_STARTED attempt after its child is reaped.

    The caller MUST establish that the worker process has exited and been
    joined before calling this function. This never retries work or authorizes
    nftables mutation. Missing records are a no-op; terminal records are kept.
    """
    _require_privilege(expected_uid)
    txid = _transaction_id(transaction_id)
    try:
        with firewall_transaction_lock(directory, expected_uid=expected_uid):
            directory_fd = _open_directory(directory, expected_uid)
            try:
                filename = _filename(txid)
                try:
                    os.stat(
                        filename, dir_fd=directory_fd, follow_symlinks=False
                    )
                except FileNotFoundError:
                    return None
                current = _read_at(directory_fd, filename, expected_uid)
                if current["transaction_id"] != txid:
                    raise FirewallRollbackProgressError(
                        "Progress záznam patří jiné transakci."
                    )
                if current["phase"] != "CHECK_STARTED":
                    return current
                updated = dict(
                    current, phase="FAILED_LOCKED", sequence=1
                )
                _publish(
                    directory_fd, filename, _encode(updated), create_only=False,
                )
                if _read_at(directory_fd, filename, expected_uid) != updated:
                    raise FirewallRollbackProgressError(
                        "Kontrolní čtení recovery progress záznamu nesouhlasí."
                    )
                return updated
            finally:
                os.close(directory_fd)
    except FirewallTransactionLockError as exc:
        raise FirewallRollbackProgressError(
            "Recovery progress záznamu selhala: transakční zámek není dostupný."
        ) from exc


def advance_rollback_progress(
    directory: str, *, transaction_id: str, attempt_id: str,
    expected_phase: str, new_phase: str, expected_sequence: int,
    expected_uid: int = 0,
) -> dict[str, Any]:
    """Compare-and-swap a check-only phase; no apply-capable phase exists."""
    _require_privilege(expected_uid)
    txid = _transaction_id(transaction_id)
    attempt = _attempt_id(attempt_id)
    if (
        not isinstance(expected_phase, str)
        or expected_phase not in _ALLOWED_PHASES
        or not isinstance(new_phase, str)
        or new_phase not in _ALLOWED_TRANSITIONS.get(expected_phase, frozenset())
        or type(expected_sequence) is not int
        or expected_sequence != 0
    ):
        raise FirewallRollbackProgressError("Nepovolený progress přechod.")
    try:
        with firewall_transaction_lock(directory, expected_uid=expected_uid):
            directory_fd = _open_directory(directory, expected_uid)
            try:
                filename = _filename(txid)
                current = _read_at(directory_fd, filename, expected_uid)
                if (
                    current["transaction_id"] != txid
                    or current["attempt_id"] != attempt
                    or current["phase"] != expected_phase
                    or current["sequence"] != expected_sequence
                ):
                    raise FirewallRollbackProgressError(
                        "Progress se mezitím změnil; compare-and-swap odmítnut."
                    )
                updated = dict(current, phase=new_phase, sequence=1)
                _publish(
                    directory_fd, filename, _encode(updated), create_only=False,
                )
                if _read_at(directory_fd, filename, expected_uid) != updated:
                    raise FirewallRollbackProgressError(
                        "Kontrolní čtení změněného progress záznamu nesouhlasí."
                    )
            finally:
                os.close(directory_fd)
    except FirewallTransactionLockError as exc:
        raise FirewallRollbackProgressError(
            "Progress přechod byl odmítnut: transakční zámek není dostupný."
        ) from exc
    return updated
