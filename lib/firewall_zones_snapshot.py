"""Secure, non-applying snapshots of the router-control nftables table.

This module only captures and verifies data. It never restores or applies rules.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import stat
import uuid
from typing import Any

from lib.firewall_zones_ownership import (
    TABLE_FAMILY,
    TABLE_NAME,
    OwnershipInspectionError,
    inspect_table_ownership,
)

SNAPSHOT_SCHEMA = 1
MAX_SNAPSHOT_BYTES = 4 * 1024 * 1024
_OBJECT_KEYS = ("table", "chain", "rule", "set", "map", "element", "counter",
                "quota", "flowtable")


class FirewallSnapshotError(RuntimeError):
    """Snapshot data or its secure storage cannot be trusted."""


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise FirewallSnapshotError("Snapshot obsahuje duplicitní JSON klíč.")
        result[key] = value
    return result


def _reject_nonfinite(value: str) -> None:
    raise FirewallSnapshotError("Snapshot obsahuje nepovolenou číselnou hodnotu.")


def _canonical_json(value: Any) -> bytes:
    try:
        return json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise FirewallSnapshotError("Snapshot nelze bezpečně serializovat.") from exc


def build_firewall_snapshot(
    ruleset: dict[str, Any],
    *,
    transaction_id: str | None = None,
    captured_at: str | None = None,
) -> dict[str, Any]:
    """Capture only the exact target table, or record that it was absent."""
    if not isinstance(ruleset, dict) or not isinstance(ruleset.get("nftables"), list):
        raise FirewallSnapshotError("Neplatná struktura nftables JSON.")
    try:
        ownership = inspect_table_ownership(ruleset)
    except OwnershipInspectionError as exc:
        raise FirewallSnapshotError(f"Vlastnictví tabulky nelze určit: {exc}") from exc

    status = ownership["status"]
    if status not in ("absent", "owned"):
        raise FirewallSnapshotError(
            f"Snapshot odmítnut: cílová tabulka má stav vlastnictví {status}."
        )

    objects: list[dict[str, Any]] = []
    if status == "owned":
        for entry in ruleset["nftables"]:
            if not isinstance(entry, dict) or len(entry) != 1:
                raise FirewallSnapshotError(
                    "Položka nftables není jednoznačný objekt."
                )
            key, obj = next(iter(entry.items()))
            if not isinstance(obj, dict):
                raise FirewallSnapshotError(f"Objekt {key} není slovník.")
            if key not in _OBJECT_KEYS:
                if (
                    obj.get("family") == TABLE_FAMILY
                    and obj.get("table") == TABLE_NAME
                ):
                    raise FirewallSnapshotError(
                        f"Snapshot obsahuje nepodporovaný objekt cílové tabulky: {key}."
                    )
                continue
            if key == "table":
                matched = (
                    obj.get("family") == TABLE_FAMILY
                    and obj.get("name") == TABLE_NAME
                )
            else:
                matched = (
                    obj.get("family") == TABLE_FAMILY
                    and obj.get("table") == TABLE_NAME
                )
            if matched:
                objects.append(entry)

        try:
            snapshot_ownership = inspect_table_ownership({"nftables": objects})
        except OwnershipInspectionError as exc:
            raise FirewallSnapshotError(f"Vlastnictví snapshotu nelze ověřit: {exc}") from exc
        if snapshot_ownership["status"] != "owned":
            raise FirewallSnapshotError("Snapshot neobsahuje přesný první baseline marker.")

    txid = transaction_id or str(uuid.uuid4())
    if not isinstance(txid, str) or not txid or len(txid) > 128:
        raise FirewallSnapshotError("Neplatné ID transakce.")
    timestamp = captured_at or ""
    if not isinstance(timestamp, str) or len(timestamp) > 64:
        raise FirewallSnapshotError("Neplatný čas pořízení snapshotu.")

    snapshot = {
        "schema": SNAPSHOT_SCHEMA,
        "transaction_id": txid,
        "captured_at": timestamp,
        "family": TABLE_FAMILY,
        "table": TABLE_NAME,
        "prior_state": status,
        "objects": objects,
    }
    _canonical_json(snapshot)
    return snapshot


def _validate_snapshot(snapshot: Any) -> None:
    expected = {
        "schema", "transaction_id", "captured_at", "family", "table",
        "prior_state", "objects",
    }
    if not isinstance(snapshot, dict) or set(snapshot) != expected:
        raise FirewallSnapshotError("Snapshot nemá očekávaná pole.")
    if type(snapshot["schema"]) is not int or snapshot["schema"] != SNAPSHOT_SCHEMA:
        raise FirewallSnapshotError("Nepodporovaná verze snapshotu.")
    if snapshot["family"] != TABLE_FAMILY or snapshot["table"] != TABLE_NAME:
        raise FirewallSnapshotError("Snapshot odkazuje na nepovolený nftables objekt.")
    if snapshot["prior_state"] not in ("absent", "owned"):
        raise FirewallSnapshotError("Snapshot obsahuje nepodporovaný původní stav.")
    if not isinstance(snapshot["transaction_id"], str) or not snapshot["transaction_id"]:
        raise FirewallSnapshotError("Snapshot nemá platné ID transakce.")
    if not isinstance(snapshot["captured_at"], str):
        raise FirewallSnapshotError("Snapshot nemá platný čas.")
    if not isinstance(snapshot["objects"], list):
        raise FirewallSnapshotError("Snapshot neobsahuje seznam objektů.")
    if snapshot["prior_state"] == "absent" and snapshot["objects"]:
        raise FirewallSnapshotError("Snapshot stavu absent nesmí obsahovat objekty.")
    if snapshot["prior_state"] == "owned":
        try:
            snapshot_ownership = inspect_table_ownership({"nftables": snapshot["objects"]})
        except OwnershipInspectionError as exc:
            raise FirewallSnapshotError(f"Vlastnický baseline snapshotu není platný: {exc}") from exc
        if snapshot_ownership["status"] != "owned":
            raise FirewallSnapshotError("Snapshot owned nemá přesný první baseline marker.")
    for item in snapshot["objects"]:
        if not isinstance(item, dict) or len(item) != 1:
            raise FirewallSnapshotError("Snapshot obsahuje neplatný objekt.")
        key, obj = next(iter(item.items()))
        if key not in _OBJECT_KEYS or not isinstance(obj, dict):
            raise FirewallSnapshotError("Snapshot obsahuje nepovolený typ objektu.")
        if key == "table":
            if obj.get("family") != TABLE_FAMILY or obj.get("name") != TABLE_NAME:
                raise FirewallSnapshotError("Snapshot obsahuje cizí tabulku.")
        elif obj.get("family") != TABLE_FAMILY or obj.get("table") != TABLE_NAME:
            raise FirewallSnapshotError("Snapshot obsahuje objekt mimo cílovou tabulku.")


def validate_firewall_snapshot(snapshot: Any) -> None:
    """Validate snapshot schema and target scope through the public module API.

    Raises FirewallSnapshotError when any field or contained object is invalid.
    This function is read-only and returns no authorization to restore or apply.
    """
    _validate_snapshot(snapshot)


def encode_snapshot(snapshot: dict[str, Any]) -> bytes:
    """Return canonical JSON envelope with a SHA-256 integrity digest."""
    _validate_snapshot(snapshot)
    payload = _canonical_json(snapshot)
    envelope = {"snapshot": snapshot, "sha256": hashlib.sha256(payload).hexdigest()}
    encoded = _canonical_json(envelope)
    if len(encoded) > MAX_SNAPSHOT_BYTES:
        raise FirewallSnapshotError("Snapshot překračuje maximální povolenou velikost.")
    return encoded + b"\n"


def decode_snapshot(data: bytes) -> dict[str, Any]:
    """Verify size, envelope shape, digest and snapshot scope before returning data."""
    if not isinstance(data, bytes) or len(data) > MAX_SNAPSHOT_BYTES:
        raise FirewallSnapshotError("Snapshot je neplatný nebo příliš velký.")
    try:
        envelope = json.loads(
            data.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_nonfinite,
        )
    except (
        UnicodeDecodeError, json.JSONDecodeError, FirewallSnapshotError
    ) as exc:
        raise FirewallSnapshotError("Snapshot není platný UTF-8 JSON.") from exc
    if not isinstance(envelope, dict) or set(envelope) != {"snapshot", "sha256"}:
        raise FirewallSnapshotError("Snapshot obálka nemá očekávaná pole.")
    snapshot = envelope["snapshot"]
    _validate_snapshot(snapshot)
    digest = hashlib.sha256(_canonical_json(snapshot)).hexdigest()
    if not isinstance(envelope["sha256"], str) or not hmac.compare_digest(
        envelope["sha256"], digest
    ):
        raise FirewallSnapshotError("Kontrolní součet snapshotu nesouhlasí.")
    return snapshot


def _open_secure_directory(directory: str, expected_uid: int) -> int:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(directory, flags)
    except OSError as exc:
        raise FirewallSnapshotError(f"Nelze bezpečně otevřít adresář snapshotů: {exc}") from exc
    info = os.fstat(fd)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != expected_uid or stat.S_IMODE(info.st_mode) != 0o700:
        os.close(fd)
        raise FirewallSnapshotError("Adresář snapshotů musí být adresář vlastněný očekávaným UID s právy 0700.")
    return fd


def write_snapshot(
    directory: str,
    filename: str,
    snapshot: dict[str, Any],
    *,
    expected_uid: int = 0,
) -> str:
    """Create-only atomic snapshot write into an already secured 0700 directory."""
    if os.geteuid() != expected_uid:
        raise FirewallSnapshotError("Snapshot smí zapisovat pouze očekávaný privilegovaný účet.")
    if not isinstance(filename, str) or not filename or filename in (".", "..") or "/" in filename or "\\" in filename:
        raise FirewallSnapshotError("Neplatný název snapshot souboru.")
    data = encode_snapshot(snapshot)
    directory_fd = _open_secure_directory(directory, expected_uid)
    temporary = f".router-control-{uuid.uuid4().hex}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    temp_fd = -1
    try:
        try:
            os.stat(filename, dir_fd=directory_fd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise FirewallSnapshotError("Snapshot se stejným názvem již existuje; přepis je zakázán.")
        temp_fd = os.open(temporary, flags, 0o600, dir_fd=directory_fd)
        os.fchmod(temp_fd, 0o600)
        with os.fdopen(temp_fd, "wb", closefd=True) as handle:
            temp_fd = -1
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.link(
            temporary, filename, src_dir_fd=directory_fd,
            dst_dir_fd=directory_fd, follow_symlinks=False,
        )
        os.unlink(temporary, dir_fd=directory_fd)
        os.fsync(directory_fd)
    except FileExistsError as exc:
        raise FirewallSnapshotError("Snapshot již existuje; přepis je zakázán.") from exc
    except OSError as exc:
        raise FirewallSnapshotError(f"Atomický zápis snapshotu selhal: {exc}") from exc
    finally:
        if temp_fd >= 0:
            os.close(temp_fd)
        try:
            os.unlink(temporary, dir_fd=directory_fd)
        except FileNotFoundError:
            pass
        os.close(directory_fd)
    return os.path.join(directory, filename)


def read_snapshot(
    directory: str,
    filename: str,
    *,
    expected_uid: int = 0,
) -> dict[str, Any]:
    """Read only a regular, correctly owned 0600 file from a secured directory."""
    if os.geteuid() != expected_uid:
        raise FirewallSnapshotError("Snapshot smí číst pouze očekávaný privilegovaný účet.")
    if not isinstance(filename, str) or not filename or filename in (".", "..") or "/" in filename or "\\" in filename:
        raise FirewallSnapshotError("Neplatný název snapshot souboru.")
    directory_fd = _open_secure_directory(directory, expected_uid)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        try:
            fd = os.open(filename, flags, dir_fd=directory_fd)
        except OSError as exc:
            raise FirewallSnapshotError(f"Snapshot nelze bezpečně otevřít: {exc}") from exc
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            if (
                not stat.S_ISREG(info.st_mode) or info.st_uid != expected_uid
                or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_size > MAX_SNAPSHOT_BYTES
            ):
                raise FirewallSnapshotError("Soubor snapshotu má nebezpečný typ, vlastníka, práva nebo velikost.")
            data = handle.read(MAX_SNAPSHOT_BYTES + 1)
        return decode_snapshot(data)
    finally:
        os.close(directory_fd)


def verify_snapshot_matches_ruleset(
    snapshot: dict[str, Any],
    current_ruleset: dict[str, Any],
) -> dict[str, Any]:
    """Compare the snapshot's exact owned-table state with a fresh read-only ruleset.

    This is a stale-state detector only. It never restores, applies or mutates rules.
    Any malformed or ownership-ambiguous current state raises FirewallSnapshotError.
    """
    _validate_snapshot(snapshot)
    current = build_firewall_snapshot(
        current_ruleset,
        transaction_id=snapshot["transaction_id"],
        captured_at=snapshot["captured_at"],
    )
    same_state = (
        snapshot["prior_state"] == current["prior_state"]
        and _canonical_json(snapshot["objects"]) == _canonical_json(current["objects"])
    )
    return {
        "matches": same_state,
        "stale": not same_state,
        "transaction_id": snapshot["transaction_id"],
        "snapshot_state": snapshot["prior_state"],
        "current_state": current["prior_state"],
        "applied": False,
        "mutated": False,
        "restore_allowed": False,
    }
