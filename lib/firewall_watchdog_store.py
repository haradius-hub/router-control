"""Root-only storage for firewall watchdog journals.

Creation is create-only. State transitions use a kernel lock and atomic
replacement. This module never starts systemd or touches nftables.
"""
from __future__ import annotations

import fcntl
import hashlib
import hmac
import json
import os
import re
import stat
import uuid
from typing import Any

from lib.firewall_transaction_lock import (
    FirewallTransactionLockError,
    firewall_transaction_lock,
)
from lib.firewall_watchdog import (
    WatchdogJournalError,
    validate_watchdog_journal,
)

MAX_WATCHDOG_JOURNAL_BYTES = 64 * 1024


class WatchdogJournalStoreError(RuntimeError):
    """The watchdog journal or its storage cannot be trusted."""


def _canonical_json(value: Any) -> bytes:
    try:
        return json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise WatchdogJournalStoreError(
            "Journal nelze bezpečně serializovat."
        ) from exc


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise WatchdogJournalStoreError("Journal obsahuje duplicitní JSON klíč.")
        result[key] = value
    return result


def encode_watchdog_journal(journal: dict[str, Any]) -> bytes:
    """Validate and encode a journal with a SHA-256 integrity envelope."""
    try:
        record = validate_watchdog_journal(journal)
    except WatchdogJournalError as exc:
        raise WatchdogJournalStoreError(f"Neplatný watchdog journal: {exc}") from exc
    payload = _canonical_json(record)
    envelope = {
        "journal": record,
        "sha256": hashlib.sha256(payload).hexdigest(),
    }
    encoded = _canonical_json(envelope)
    if len(encoded) + 1 > MAX_WATCHDOG_JOURNAL_BYTES:
        raise WatchdogJournalStoreError("Watchdog journal překračuje limit velikosti.")
    return encoded + b"\n"


def decode_watchdog_journal(data: bytes) -> dict[str, Any]:
    """Verify size, JSON structure, schema and digest before returning a journal."""
    if not isinstance(data, bytes) or not data or len(data) > MAX_WATCHDOG_JOURNAL_BYTES:
        raise WatchdogJournalStoreError("Journal je prázdný, neplatný nebo příliš velký.")
    try:
        envelope = json.loads(
            data.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise WatchdogJournalStoreError("Journal není platný UTF-8 JSON.") from exc
    if not isinstance(envelope, dict) or set(envelope) != {"journal", "sha256"}:
        raise WatchdogJournalStoreError("Obálka journalu nemá očekávaná pole.")
    try:
        record = validate_watchdog_journal(envelope["journal"])
    except WatchdogJournalError as exc:
        raise WatchdogJournalStoreError(f"Neplatný watchdog journal: {exc}") from exc
    digest = hashlib.sha256(_canonical_json(record)).hexdigest()
    supplied = envelope["sha256"]
    if not isinstance(supplied, str) or not hmac.compare_digest(supplied, digest):
        raise WatchdogJournalStoreError("Kontrolní součet watchdog journalu nesouhlasí.")
    return record


def _open_secure_directory(directory: str, expected_uid: int) -> int:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    try:
        fd = os.open(directory, flags)
    except OSError as exc:
        raise WatchdogJournalStoreError(
            f"Nelze bezpečně otevřít adresář journalu: {exc}"
        ) from exc
    info = os.fstat(fd)
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != expected_uid
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        os.close(fd)
        raise WatchdogJournalStoreError(
            "Adresář journalu musí být adresář očekávaného vlastníka s právy 0700."
        )
    return fd


def _validate_filename(filename: str) -> None:
    if (
        not isinstance(filename, str)
        or not filename
        or filename in (".", "..")
        or len(filename) > 128
        or "/" in filename
        or "\\" in filename
        or "\x00" in filename
    ):
        raise WatchdogJournalStoreError("Neplatný název journal souboru.")


def _write_watchdog_journal_with_transaction_lock_held(
    directory: str,
    filename: str,
    journal: dict[str, Any],
    *,
    expected_uid: int = 0,
) -> str:
    """Create-only journal write; caller must already hold transaction lock."""
    if os.geteuid() != expected_uid:
        raise WatchdogJournalStoreError(
            "Journal smí zapisovat pouze očekávaný privilegovaný účet."
        )
    _validate_filename(filename)
    if (
        not isinstance(journal, dict)
        or journal.get("state") != "PREPARED"
        or journal.get("reason") != "prepared"
        or journal.get("fingerprint_evidence") is not None
    ):
        raise WatchdogJournalStoreError(
            "Nový watchdog journal lze vytvořit pouze ve stavu PREPARED bez fingerprint evidence."
        )
    data = encode_watchdog_journal(journal)
    directory_fd = _open_secure_directory(directory, expected_uid)
    temporary = f".router-control-journal-{uuid.uuid4().hex}.tmp"
    flags = (
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    )
    temp_fd = -1
    try:
        try:
            os.stat(filename, dir_fd=directory_fd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise WatchdogJournalStoreError(
                "Journal se stejným názvem již existuje; přepis je zakázán."
            )
        temp_fd = os.open(temporary, flags, 0o600, dir_fd=directory_fd)
        os.fchmod(temp_fd, 0o600)
        with os.fdopen(temp_fd, "wb", closefd=True) as handle:
            temp_fd = -1
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        # Hard-link publication is atomic and fails if the destination exists.
        os.link(
            temporary, filename, src_dir_fd=directory_fd,
            dst_dir_fd=directory_fd, follow_symlinks=False,
        )
        os.unlink(temporary, dir_fd=directory_fd)
        os.fsync(directory_fd)
    except FileExistsError as exc:
        raise WatchdogJournalStoreError(
            "Journal již existuje; přepis je zakázán."
        ) from exc
    except OSError as exc:
        raise WatchdogJournalStoreError(
            f"Atomické vytvoření journalu selhalo: {exc}"
        ) from exc
    finally:
        if temp_fd >= 0:
            os.close(temp_fd)
        try:
            os.unlink(temporary, dir_fd=directory_fd)
        except FileNotFoundError:
            pass
        os.close(directory_fd)
    return os.path.join(directory, filename)




def write_watchdog_journal(
    directory: str,
    filename: str,
    journal: dict[str, Any],
    *,
    expected_uid: int = 0,
) -> str:
    """Create a journal while holding the transaction lock.

    A coordinator that already owns the transaction lock must call the private
    locked helper to avoid re-entering flock through a second file descriptor.
    """
    if type(expected_uid) is not int or expected_uid < 0:
        raise WatchdogJournalStoreError("Neplatné UID úložiště.")
    _validate_filename(filename)
    try:
        with firewall_transaction_lock(directory, expected_uid=expected_uid):
            return _write_watchdog_journal_with_transaction_lock_held(
                directory, filename, journal, expected_uid=expected_uid
            )
    except FirewallTransactionLockError as exc:
        raise WatchdogJournalStoreError(
            "Vytvoření journalu bylo odmítnuto: transakční zámek není dostupný."
        ) from exc

def read_watchdog_journal(
    directory: str,
    filename: str,
    *,
    expected_uid: int = 0,
) -> dict[str, Any]:
    """Read only a regular, correctly owned 0600 journal from a secured directory."""
    if os.geteuid() != expected_uid:
        raise WatchdogJournalStoreError(
            "Journal smí číst pouze očekávaný privilegovaný účet."
        )
    _validate_filename(filename)
    directory_fd = _open_secure_directory(directory, expected_uid)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        try:
            fd = os.open(filename, flags, dir_fd=directory_fd)
        except OSError as exc:
            raise WatchdogJournalStoreError(
                f"Journal nelze bezpečně otevřít: {exc}"
            ) from exc
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != expected_uid
                or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_size > MAX_WATCHDOG_JOURNAL_BYTES
            ):
                raise WatchdogJournalStoreError(
                    "Soubor journalu má nebezpečný typ, vlastníka, práva nebo velikost."
                )
            data = handle.read(MAX_WATCHDOG_JOURNAL_BYTES + 1)
        return decode_watchdog_journal(data)
    finally:
        os.close(directory_fd)


_ALLOWED_TRANSITIONS = {
    ("PREPARED", "ARMED"): frozenset({"armed"}),
    ("PREPARED", "FAILED_LOCKED"): frozenset({"journal_invalid", "ownership_changed"}),
    ("ARMED", "COMMITTED"): frozenset({"confirmed"}),
    ("ARMED", "ROLLBACK_REQUIRED"): frozenset({
        "deadline_expired", "boot_changed", "journal_invalid", "ownership_changed",
    }),
    ("ARMED", "FAILED_LOCKED"): frozenset({"journal_invalid", "ownership_changed"}),
    ("ROLLBACK_REQUIRED", "ROLLING_BACK"): frozenset({"rollback_started"}),
    ("ROLLBACK_REQUIRED", "FAILED_LOCKED"): frozenset({
        "journal_invalid", "ownership_changed",
    }),
    ("ROLLING_BACK", "ROLLED_BACK"): frozenset({"rollback_verified"}),
    ("ROLLING_BACK", "FAILED_LOCKED"): frozenset({
        "rollback_failed", "journal_invalid", "ownership_changed",
    }),
}


def _read_watchdog_journal_at(
    directory_fd: int, filename: str, expected_uid: int
) -> dict[str, Any]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(filename, flags, dir_fd=directory_fd)
    except OSError as exc:
        raise WatchdogJournalStoreError(
            f"Journal nelze bezpečně otevřít: {exc}"
        ) from exc
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != expected_uid
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_size > MAX_WATCHDOG_JOURNAL_BYTES
        ):
            raise WatchdogJournalStoreError(
                "Soubor journalu má nebezpečný typ, vlastníka, práva nebo velikost."
            )
        data = handle.read(MAX_WATCHDOG_JOURNAL_BYTES + 1)
    return decode_watchdog_journal(data)


def _update_watchdog_journal_with_transaction_lock_held(
    directory: str,
    filename: str,
    *,
    expected_transaction_id: str,
    expected_state: str,
    new_state: str,
    reason: str,
    now: float,
    fingerprint: dict[str, Any] | None = None,
    expected_uid: int = 0,
) -> dict[str, Any]:
    """Perform one compare-and-swap state transition under an exclusive kernel lock.

    The transaction and snapshot identity, boot ID, creation time and deadline
    are immutable. Terminal states cannot be changed.
    """
    if os.geteuid() != expected_uid:
        raise WatchdogJournalStoreError(
            "Journal smí měnit pouze očekávaný privilegovaný účet."
        )
    _validate_filename(filename)
    if not isinstance(expected_transaction_id, str) or not expected_transaction_id:
        raise WatchdogJournalStoreError("Chybí očekávané ID transakce.")
    transition_reasons = _ALLOWED_TRANSITIONS.get((expected_state, new_state))
    if transition_reasons is None or reason not in transition_reasons:
        raise WatchdogJournalStoreError("Nepovolený přechod watchdog journalu.")
    if isinstance(now, bool) or not isinstance(now, (int, float)):
        raise WatchdogJournalStoreError("Neplatný čas přechodu.")

    directory_fd = _open_secure_directory(directory, expected_uid)
    lock_name = filename + ".lock"
    lock_fd = -1
    temp_name = f".router-control-journal-{uuid.uuid4().hex}.tmp"
    temp_fd = -1
    try:
        lock_flags = (
            os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        )
        try:
            lock_fd = os.open(lock_name, lock_flags, 0o600, dir_fd=directory_fd)
        except OSError as exc:
            raise WatchdogJournalStoreError(
                f"Nelze bezpečně otevřít zámek journalu: {exc}"
            ) from exc
        lock_info = os.fstat(lock_fd)
        if (
            not stat.S_ISREG(lock_info.st_mode)
            or lock_info.st_uid != expected_uid
            or stat.S_IMODE(lock_info.st_mode) != 0o600
        ):
            raise WatchdogJournalStoreError(
                "Soubor zámku má nebezpečný typ, vlastníka nebo práva."
            )
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise WatchdogJournalStoreError(
                "Journal právě mění jiný proces; opakuj požadavek později."
            ) from exc

        current = _read_watchdog_journal_at(
            directory_fd, filename, expected_uid
        )
        if current["transaction_id"] != expected_transaction_id:
            raise WatchdogJournalStoreError("ID transakce neodpovídá journalu.")
        if current["state"] != expected_state:
            raise WatchdogJournalStoreError(
                "Stav journalu se mezitím změnil; přechod byl odmítnut."
            )
        if now < current["last_transition_at"]:
            raise WatchdogJournalStoreError(
                "Čas přechodu nesmí být starší než předchozí změna."
            )

        updated = dict(current)
        if (expected_state, new_state) == ("PREPARED", "ARMED"):
            if not isinstance(fingerprint, dict) or set(fingerprint) != {
                "schema", "family", "table", "sha256", "object_count",
                "application_allowed", "nftables_mutated",
            }:
                raise WatchdogJournalStoreError(
                    "Přechod do ARMED vyžaduje čerstvý validní fingerprint."
                )
            digest = fingerprint.get("sha256")
            count = fingerprint.get("object_count")
            if (
                type(fingerprint.get("schema")) is not int or fingerprint["schema"] != 1
                or fingerprint.get("family") != "inet"
                or fingerprint.get("table") != "router_control_zones"
                or not isinstance(digest, str)
                or re.fullmatch(r"[0-9a-f]{64}", digest) is None
                or type(count) is not int or count < 1
                or fingerprint.get("application_allowed") is not False
                or fingerprint.get("nftables_mutated") is not False
            ):
                raise WatchdogJournalStoreError("Fingerprint nemá platný bezpečnostní formát.")
            updated["fingerprint_evidence"] = {
                "schema": fingerprint["schema"],
                "family": fingerprint["family"],
                "table": fingerprint["table"],
                "sha256": digest,
                "object_count": count,
                "transaction_id": current["transaction_id"],
                "snapshot_id": current["snapshot_id"],
                "boot_id": current["boot_id"],
                "journal_schema": current["schema"],
            }
        elif fingerprint is not None:
            raise WatchdogJournalStoreError(
                "Fingerprint lze připojit pouze při přechodu PREPARED → ARMED."
            )
        updated.update({
            "state": new_state,
            "reason": reason,
            "last_transition_at": float(now),
        })
        data = encode_watchdog_journal(updated)

        # Refuse to replace an unexpected object; O_NOFOLLOW protects the open.
        _read_watchdog_journal_at(directory_fd, filename, expected_uid)
        temp_flags = (
            os.O_WRONLY | os.O_CREAT | os.O_EXCL
            | getattr(os, "O_NOFOLLOW", 0)
        )
        temp_fd = os.open(temp_name, temp_flags, 0o600, dir_fd=directory_fd)
        os.fchmod(temp_fd, 0o600)
        with os.fdopen(temp_fd, "wb", closefd=True) as handle:
            temp_fd = -1
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(
            temp_name, filename,
            src_dir_fd=directory_fd, dst_dir_fd=directory_fd,
        )
        os.fsync(directory_fd)
        return updated
    except WatchdogJournalStoreError:
        raise
    except OSError as exc:
        raise WatchdogJournalStoreError(
            f"Atomický přechod journalu selhal: {exc}"
        ) from exc
    finally:
        if temp_fd >= 0:
            os.close(temp_fd)
        try:
            os.unlink(temp_name, dir_fd=directory_fd)
        except FileNotFoundError:
            pass
        if lock_fd >= 0:
            os.close(lock_fd)
        os.close(directory_fd)


def update_watchdog_journal(
    directory: str,
    filename: str,
    *,
    expected_transaction_id: str,
    expected_state: str,
    new_state: str,
    reason: str,
    now: float,
    fingerprint: dict[str, Any] | None = None,
    expected_uid: int = 0,
) -> dict[str, Any]:
    """Acquire transaction lock before the per-journal lock.

    A coordinator already holding the transaction lock must use the private
    locked helper to avoid re-entering flock through another file descriptor.
    """
    if os.geteuid() != expected_uid:
        raise WatchdogJournalStoreError(
            "Journal smí měnit pouze očekávaný privilegovaný účet."
        )
    _validate_filename(filename)
    if not isinstance(expected_transaction_id, str) or not expected_transaction_id:
        raise WatchdogJournalStoreError("Chybí očekávané ID transakce.")
    transition_reasons = _ALLOWED_TRANSITIONS.get((expected_state, new_state))
    if transition_reasons is None or reason not in transition_reasons:
        raise WatchdogJournalStoreError("Nepovolený přechod watchdog journalu.")
    if isinstance(now, bool) or not isinstance(now, (int, float)):
        raise WatchdogJournalStoreError("Neplatný čas přechodu.")
    if expected_state == "PREPARED" and new_state == "ARMED":
        raise WatchdogJournalStoreError(
            "Přechod do ARMED smí provést pouze transakční koordinátor "
            "po ověření watchdog rollback workeru a čerstvého live fingerprintu."
        )
    if expected_state in {"ROLLBACK_REQUIRED", "ROLLING_BACK"}:
        raise WatchdogJournalStoreError(
            "Rollbackové přechody smí provádět pouze ověřený rollback worker "
            "pod společným transakčním zámkem."
        )
    try:
        with firewall_transaction_lock(directory, expected_uid=expected_uid):
            return _update_watchdog_journal_with_transaction_lock_held(
                directory, filename,
                expected_transaction_id=expected_transaction_id,
                expected_state=expected_state, new_state=new_state,
                reason=reason, now=now, fingerprint=fingerprint,
                expected_uid=expected_uid,
            )
    except FirewallTransactionLockError as exc:
        raise WatchdogJournalStoreError(
            "Přechod journalu byl odmítnut: transakční zámek není dostupný."
        ) from exc
