"""Root-only, create-only storage for firewall watchdog journals.

This module validates and persists journal data. It does not update journal
states, acquire transaction locks, start systemd units or touch nftables.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import stat
import uuid
from typing import Any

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


def write_watchdog_journal(
    directory: str,
    filename: str,
    journal: dict[str, Any],
    *,
    expected_uid: int = 0,
) -> str:
    """Atomicky vytvoří nový journal; existující soubor nikdy nepřepisuje."""
    if os.geteuid() != expected_uid:
        raise WatchdogJournalStoreError(
            "Journal smí zapisovat pouze očekávaný privilegovaný účet."
        )
    _validate_filename(filename)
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
