"""Fail-closed preparation of firewall transactions.

This stage persists and cross-checks a scoped snapshot and PREPARED watchdog
journal. It deliberately cannot arm the watchdog or apply nftables rules.
"""
from __future__ import annotations

import math
import uuid
from typing import Any

from lib.firewall_zones_snapshot import (
    FirewallSnapshotError,
    build_firewall_snapshot,
    read_snapshot,
    write_snapshot,
)
from lib.firewall_zones_fingerprint import (
    FirewallFingerprintError,
    capture_owned_table_fingerprint,
    fingerprint_owned_table,
)
from lib.firewall_transaction_lock import (
    FirewallTransactionLockError,
    firewall_transaction_lock,
)

from lib.firewall_watchdog_store import (
    WatchdogJournalStoreError,
    read_watchdog_journal,
    _write_watchdog_journal_with_transaction_lock_held,
)

DEFAULT_JOURNAL_FILENAME = "active.json"
MIN_CONFIRMATION_WINDOW = 30
MAX_CONFIRMATION_WINDOW = 900


class FirewallTransactionError(RuntimeError):
    """A firewall transaction could not be prepared safely."""


def _validate_boot_id(value: str) -> str:
    if not isinstance(value, str):
        raise FirewallTransactionError("Neplatné boot ID.")
    try:
        normalized = str(uuid.UUID(value))
    except (ValueError, TypeError, AttributeError) as exc:
        raise FirewallTransactionError("Neplatné boot ID.") from exc
    if normalized != value.lower():
        raise FirewallTransactionError("Boot ID nemá kanonický formát.")
    return normalized


def _validate_transaction_id(value: str | None) -> str:
    if value is None:
        return str(uuid.uuid4())
    if not isinstance(value, str):
        raise FirewallTransactionError("Neplatné ID transakce.")
    try:
        normalized = str(uuid.UUID(value))
    except (ValueError, TypeError, AttributeError) as exc:
        raise FirewallTransactionError("Neplatné ID transakce.") from exc
    if normalized != value.lower():
        raise FirewallTransactionError("ID transakce nemá kanonický formát.")
    return normalized


def _validate_time(value: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise FirewallTransactionError("Neplatný systémový čas.")
    try:
        timestamp = float(value)
    except (OverflowError, TypeError, ValueError) as exc:
        raise FirewallTransactionError("Neplatný systémový čas.") from exc
    if not math.isfinite(timestamp) or timestamp < 0:
        raise FirewallTransactionError("Neplatný systémový čas.")
    return timestamp


def _prepare_firewall_transaction_locked(
    ruleset: dict[str, Any],
    snapshot_directory: str,
    watchdog_directory: str,
    *,
    boot_id: str,
    now: float,
    confirmation_window: int = 120,
    transaction_id: str | None = None,
    expected_uid: int = 0,
) -> dict[str, Any]:
    """Persist a snapshot and PREPARED journal, without arming or applying.

    The snapshot is written first. If journal creation or read-back fails, the
    snapshot is intentionally retained as an orphan for administrator review;
    this function never deletes evidence or attempts an automatic retry.
    """
    timestamp = _validate_time(now)
    if (
        type(confirmation_window) is not int
        or not MIN_CONFIRMATION_WINDOW <= confirmation_window <= MAX_CONFIRMATION_WINDOW
    ):
        raise FirewallTransactionError(
            f"Časové okno musí být {MIN_CONFIRMATION_WINDOW} až "
            f"{MAX_CONFIRMATION_WINDOW} sekund."
        )
    deadline = timestamp + confirmation_window
    if not math.isfinite(deadline) or deadline <= timestamp:
        raise FirewallTransactionError("Deadline transakce není platný.")
    if type(expected_uid) is not int or expected_uid < 0:
        raise FirewallTransactionError("Neplatné UID úložiště.")

    boot_id = _validate_boot_id(boot_id)
    txid = _validate_transaction_id(transaction_id)
    snapshot_id = f"snapshot-{txid}.json"
    journal = {
        "schema": 2,
        "transaction_id": txid,
        "state": "PREPARED",
        "snapshot_id": snapshot_id,
        "boot_id": boot_id,
        "created_at": timestamp,
        "deadline_at": deadline,
        "last_transition_at": timestamp,
        "reason": "prepared",
        "fingerprint_evidence": None,
    }

    try:
        snapshot = build_firewall_snapshot(
            ruleset, transaction_id=txid, captured_at=str(timestamp)
        )
        write_snapshot(
            snapshot_directory, snapshot_id, snapshot, expected_uid=expected_uid
        )
        stored_snapshot = read_snapshot(
            snapshot_directory, snapshot_id, expected_uid=expected_uid
        )
        if (
            stored_snapshot != snapshot
            or stored_snapshot.get("transaction_id") != txid
        ):
            raise FirewallTransactionError("Kontrolní čtení snapshotu nesouhlasí.")

        _write_watchdog_journal_with_transaction_lock_held(
            watchdog_directory, DEFAULT_JOURNAL_FILENAME, journal,
            expected_uid=expected_uid,
        )
        stored_journal = read_watchdog_journal(
            watchdog_directory, DEFAULT_JOURNAL_FILENAME,
            expected_uid=expected_uid,
        )
        if (
            stored_journal != journal
            or stored_journal.get("transaction_id") != txid
            or stored_journal.get("snapshot_id") != snapshot_id
            or stored_journal.get("boot_id") != boot_id
            or stored_snapshot.get("transaction_id")
            != stored_journal.get("transaction_id")
        ):
            raise FirewallTransactionError(
                "Kontrolní čtení journalu a snapshotu není konzistentní."
            )
    except (FirewallSnapshotError, WatchdogJournalStoreError) as exc:
        raise FirewallTransactionError(
            "Příprava transakce selhala; firewall nesmí být aplikován."
        ) from exc

    return {
        "transaction_id": txid,
        "snapshot_id": snapshot_id,
        "state": "PREPARED",
        "application_allowed": False,
        "watchdog_armed": False,
        "nftables_mutated": False,
        "snapshot_verified": True,
        "journal_verified": True,
        "reason": "watchdog_rollback_worker_not_implemented",
    }


def _verify_prepared_transaction_live_state_locked(
    snapshot_directory: str,
    watchdog_directory: str,
    *,
    transaction_id: str,
    boot_id: str,
    expected_uid: int = 0,
) -> dict[str, Any]:
    """Verify that a PREPARED transaction still matches the live owned table.

    The fingerprint is captured internally from nftables; callers cannot supply
    digest fields. This is a read-only pre-apply stale-state check only. It
    neither persists fingerprint evidence nor arms the watchdog.
    """
    txid = _validate_transaction_id(transaction_id)
    current_boot = _validate_boot_id(boot_id)
    if type(expected_uid) is not int or expected_uid < 0:
        raise FirewallTransactionError("Neplatné UID úložiště.")

    try:
        journal = read_watchdog_journal(
            watchdog_directory, DEFAULT_JOURNAL_FILENAME,
            expected_uid=expected_uid,
        )
        if (
            journal.get("state") != "PREPARED"
            or journal.get("transaction_id") != txid
            or journal.get("boot_id") != current_boot
        ):
            raise FirewallTransactionError(
                "Journal neodpovídá očekávané připravené transakci."
            )
        snapshot_id = journal.get("snapshot_id")
        if snapshot_id != f"snapshot-{txid}.json":
            raise FirewallTransactionError(
                "Journal odkazuje na neočekávaný snapshot."
            )
        snapshot = read_snapshot(
            snapshot_directory, snapshot_id, expected_uid=expected_uid
        )
        if (
            snapshot.get("transaction_id") != txid
            or snapshot.get("family") != "inet"
            or snapshot.get("table") != "router_control_zones"
        ):
            raise FirewallTransactionError(
                "Snapshot není svázán s připravenou transakcí."
            )
        if snapshot.get("prior_state") != "owned":
            raise FirewallTransactionError(
                "Snapshot neobsahuje dříve vlastněnou tabulku; live fingerprint nelze porovnat."
            )

        snapshot_fingerprint = fingerprint_owned_table({
            "nftables": snapshot["objects"]
        })
        live_fingerprint = capture_owned_table_fingerprint()
        if (
            live_fingerprint["sha256"] != snapshot_fingerprint["sha256"]
            or live_fingerprint["object_count"] != snapshot_fingerprint["object_count"]
        ):
            raise FirewallTransactionError(
                "Spravovaná nftables tabulka se od pořízení snapshotu změnila."
            )
    except (
        FirewallSnapshotError, WatchdogJournalStoreError,
        FirewallFingerprintError,
    ) as exc:
        raise FirewallTransactionError(
            "Read-only kontrola připravené transakce selhala; pokračování je zakázáno."
        ) from exc

    return {
        "transaction_id": txid,
        "snapshot_id": snapshot_id,
        "state": "PREPARED",
        "live_state_matches_snapshot": True,
        "fingerprint": live_fingerprint,
        "fingerprint_persisted": False,
        "post_apply_proof": False,
        "application_allowed": False,
        "watchdog_armed": False,
        "nftables_mutated": False,
        "reason": "pre_apply_state_verified_only",
    }



def prepare_firewall_transaction(
    ruleset: dict[str, Any],
    snapshot_directory: str,
    watchdog_directory: str,
    *,
    boot_id: str,
    now: float,
    confirmation_window: int = 120,
    transaction_id: str | None = None,
    expected_uid: int = 0,
) -> dict[str, Any]:
    """Serialize snapshot/journal preparation against other lock-aware paths."""
    if type(expected_uid) is not int or expected_uid < 0:
        raise FirewallTransactionError("Neplatné UID úložiště.")
    timestamp = _validate_time(now)
    if (
        type(confirmation_window) is not int
        or not MIN_CONFIRMATION_WINDOW <= confirmation_window <= MAX_CONFIRMATION_WINDOW
    ):
        raise FirewallTransactionError(
            f"Časové okno musí být {MIN_CONFIRMATION_WINDOW} až "
            f"{MAX_CONFIRMATION_WINDOW} sekund."
        )
    deadline = timestamp + confirmation_window
    if not math.isfinite(deadline) or deadline <= timestamp:
        raise FirewallTransactionError("Deadline transakce není platný.")
    normalized_boot = _validate_boot_id(boot_id)
    normalized_txid = _validate_transaction_id(transaction_id)

    try:
        with firewall_transaction_lock(
            watchdog_directory, expected_uid=expected_uid
        ):
            return _prepare_firewall_transaction_locked(
                ruleset,
                snapshot_directory,
                watchdog_directory,
                boot_id=normalized_boot,
                now=timestamp,
                confirmation_window=confirmation_window,
                transaction_id=normalized_txid,
                expected_uid=expected_uid,
            )
    except FirewallTransactionLockError as exc:
        raise FirewallTransactionError(
            "Příprava firewallové transakce byla odmítnuta: transakční zámek není dostupný."
        ) from exc


def verify_prepared_transaction_live_state(
    snapshot_directory: str,
    watchdog_directory: str,
    *,
    transaction_id: str,
    boot_id: str,
    expected_uid: int = 0,
) -> dict[str, Any]:
    """Serialize the read-only live-state check with other lock-aware paths."""
    if type(expected_uid) is not int or expected_uid < 0:
        raise FirewallTransactionError("Neplatné UID úložiště.")
    normalized_txid = _validate_transaction_id(transaction_id)
    normalized_boot = _validate_boot_id(boot_id)
    try:
        with firewall_transaction_lock(
            watchdog_directory, expected_uid=expected_uid
        ):
            return _verify_prepared_transaction_live_state_locked(
                snapshot_directory,
                watchdog_directory,
                transaction_id=normalized_txid,
                boot_id=normalized_boot,
                expected_uid=expected_uid,
            )
    except FirewallTransactionLockError as exc:
        raise FirewallTransactionError(
            "Read-only kontrola byla odmítnuta: transakční zámek není dostupný."
        ) from exc
