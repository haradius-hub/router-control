"""Read-only, fail-closed preflight for a future firewall rollback worker.

This module verifies durable transaction evidence and the current live table.
It never transitions the journal, invokes nftables mutation commands, or
authorizes rollback application.
"""
from __future__ import annotations

import uuid
from typing import Any

from lib.firewall_transaction_lock import (
    FirewallTransactionLockError,
    firewall_transaction_lock,
)
from lib.firewall_watchdog_store import (
    WatchdogJournalStoreError,
    read_watchdog_journal,
)
from lib.firewall_zones_fingerprint import (
    FirewallFingerprintError,
    capture_nftables_ruleset,
)
from lib.firewall_rollback_plan import (
    FirewallRollbackPlanError,
    build_firewall_rollback_plan,
)
from lib.firewall_zones_snapshot import (
    FirewallSnapshotError,
    read_snapshot,
)

DEFAULT_JOURNAL_FILENAME = "active.json"


class FirewallRollbackPreflightError(RuntimeError):
    """Rollback preconditions could not be proven safe."""


def _validate_transaction_id(value: str) -> str:
    if not isinstance(value, str):
        raise FirewallRollbackPreflightError("Neplatné ID rollback transakce.")
    try:
        normalized = str(uuid.UUID(value))
    except (ValueError, TypeError, AttributeError) as exc:
        raise FirewallRollbackPreflightError(
            "Neplatné ID rollback transakce."
        ) from exc
    if normalized != value.lower():
        raise FirewallRollbackPreflightError(
            "ID rollback transakce nemá kanonický formát."
        )
    return normalized


def _verify_firewall_rollback_preflight_locked(
    snapshot_directory: str,
    watchdog_directory: str,
    *,
    transaction_id: str,
    expected_uid: int,
) -> dict[str, Any]:
    """Load and cross-check durable evidence while caller holds transaction lock."""
    try:
        journal = read_watchdog_journal(
            watchdog_directory, DEFAULT_JOURNAL_FILENAME,
            expected_uid=expected_uid,
        )
        if journal.get("transaction_id") != transaction_id:
            raise FirewallRollbackPreflightError(
                "Journal nepatří požadované transakci."
            )
        if journal.get("state") != "ROLLBACK_REQUIRED":
            raise FirewallRollbackPreflightError(
                "Rollback lze připravit pouze ze stavu ROLLBACK_REQUIRED."
            )
        if journal.get("reason") not in {"deadline_expired", "boot_changed"}:
            raise FirewallRollbackPreflightError(
                "Důvod rollbacku není bezpečně podporován."
            )

        snapshot_id = f"snapshot-{transaction_id}.json"
        if journal.get("snapshot_id") != snapshot_id:
            raise FirewallRollbackPreflightError(
                "Journal odkazuje na neočekávaný snapshot."
            )
        evidence = journal.get("fingerprint_evidence")
        if not isinstance(evidence, dict) or (
            evidence.get("transaction_id") != transaction_id
            or evidence.get("snapshot_id") != snapshot_id
            or evidence.get("boot_id") != journal.get("boot_id")
            or evidence.get("journal_schema") != journal.get("schema")
            or evidence.get("family") != "inet"
            or evidence.get("table") != "router_control_zones"
        ):
            raise FirewallRollbackPreflightError(
                "Fingerprint evidence není svázána s journalem a snapshotem."
            )

        snapshot = read_snapshot(
            snapshot_directory, snapshot_id, expected_uid=expected_uid
        )
        if (
            snapshot.get("transaction_id") != transaction_id
            or snapshot.get("family") != "inet"
            or snapshot.get("table") != "router_control_zones"
        ):
            raise FirewallRollbackPreflightError(
                "Snapshot nepatří přesně této rollback transakci."
            )

        # The strict capture is read-only. The planner independently checks
        # exact ownership and recomputes the target-table fingerprint.
        ruleset = capture_nftables_ruleset()
        plan = build_firewall_rollback_plan(
            snapshot,
            ruleset,
            evidence,
            transaction_id=transaction_id,
            snapshot_id=snapshot_id,
            boot_id=journal["boot_id"],
        )

    except (
        WatchdogJournalStoreError,
        FirewallSnapshotError,
        FirewallFingerprintError,
        FirewallRollbackPlanError,
        RuntimeError,
    ) as exc:
        raise FirewallRollbackPreflightError(
            "Rollback preflight selhal; firewall nesmí být změněn."
        ) from exc

    return {
        "transaction_id": transaction_id,
        "snapshot_id": snapshot_id,
        "journal_state": journal["state"],
        "rollback_reason": journal["reason"],
        "prior_state": snapshot["prior_state"],
        "live_fingerprint": {
            "schema": evidence["schema"],
            "family": evidence["family"],
            "table": evidence["table"],
            "sha256": plan["expected_current_sha256"],
            "object_count": plan["expected_current_object_count"],
        },
        "restore_plan": plan,
        "journal_verified": True,
        "snapshot_verified": True,
        "fingerprint_verified": True,
        "rollback_preflight_verified": True,
        "rollback_allowed": False,
        "application_allowed": False,
        "nftables_mutated": False,
        "journal_changed": False,
        "next_step": "worker_revalidation_required",
    }


def verify_firewall_rollback_preflight(
    snapshot_directory: str,
    watchdog_directory: str,
    *,
    transaction_id: str,
    expected_uid: int = 0,
) -> dict[str, Any]:
    """Verify rollback evidence under the shared lock; perform no mutation."""
    txid = _validate_transaction_id(transaction_id)
    if type(expected_uid) is not int or expected_uid < 0:
        raise FirewallRollbackPreflightError("Neplatné UID rollback úložiště.")
    try:
        with firewall_transaction_lock(
            watchdog_directory, expected_uid=expected_uid
        ):
            return _verify_firewall_rollback_preflight_locked(
                snapshot_directory, watchdog_directory,
                transaction_id=txid, expected_uid=expected_uid,
            )
    except FirewallTransactionLockError as exc:
        raise FirewallRollbackPreflightError(
            "Rollback preflight byl odmítnut: transakční zámek není dostupný."
        ) from exc
