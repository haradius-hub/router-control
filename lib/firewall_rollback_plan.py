"""Read-only, fail-closed planner for exact owned-table rollback operations.

The planner emits no executable command and authorizes no mutation. It may
return a strict atomic batch as data for a future independently verified worker.
"""
from __future__ import annotations

from typing import Any

from lib.firewall_zones_fingerprint import (
    FirewallFingerprintError,
    fingerprint_owned_table,
)
from lib.firewall_zones_ownership import (
    TABLE_FAMILY,
    TABLE_NAME,
    OWNER_MARKER,
    OwnershipInspectionError,
    inspect_table_ownership,
)
from lib.firewall_zones_snapshot import (
    FirewallSnapshotError,
    validate_firewall_snapshot,
)


from lib.firewall_zones_restore_batch import (
    FirewallRestoreBatchError,
    build_atomic_restore_batch,
)


class FirewallRollbackPlanError(ValueError):
    """A rollback plan cannot be proven safe."""


def build_firewall_rollback_plan(
    snapshot: dict[str, Any],
    current_ruleset: dict[str, Any],
    fingerprint_evidence: dict[str, Any],
    *,
    transaction_id: str,
    snapshot_id: str,
    boot_id: str,
) -> dict[str, Any]:
    """Build a non-applying rollback plan for the exact owned table only."""
    try:
        validate_firewall_snapshot(snapshot)
    except FirewallSnapshotError as exc:
        raise FirewallRollbackPlanError(f"Snapshot není důvěryhodný: {exc}") from exc

    if (
        not isinstance(transaction_id, str) or not transaction_id
        or not isinstance(snapshot_id, str) or not snapshot_id
        or not isinstance(boot_id, str) or not boot_id
        or snapshot.get("transaction_id") != transaction_id
    ):
        raise FirewallRollbackPlanError("Identita transakce nebo snapshotu nesouhlasí.")

    expected_fields = {
        "schema", "family", "table", "sha256", "object_count",
        "transaction_id", "snapshot_id", "boot_id", "journal_schema",
    }
    if not isinstance(fingerprint_evidence, dict) or set(fingerprint_evidence) != expected_fields:
        raise FirewallRollbackPlanError("Fingerprint evidence nemá přesná pole.")
    if (
        type(fingerprint_evidence.get("schema")) is not int
        or fingerprint_evidence.get("schema") != 1
        or type(fingerprint_evidence.get("journal_schema")) is not int
        or fingerprint_evidence.get("family") != TABLE_FAMILY
        or fingerprint_evidence.get("table") != TABLE_NAME
        or not isinstance(fingerprint_evidence.get("sha256"), str)
        or len(fingerprint_evidence.get("sha256", "")) != 64
        or any(ch not in "0123456789abcdef" for ch in fingerprint_evidence.get("sha256", ""))
        or type(fingerprint_evidence.get("object_count")) is not int
        or fingerprint_evidence.get("object_count") < 1
        or fingerprint_evidence.get("transaction_id") != transaction_id
        or fingerprint_evidence.get("snapshot_id") != snapshot_id
        or fingerprint_evidence.get("boot_id") != boot_id
        or fingerprint_evidence.get("journal_schema") != 2
    ):
        raise FirewallRollbackPlanError("Fingerprint evidence není svázána s transakcí.")

    try:
        ownership = inspect_table_ownership(current_ruleset)
        live = fingerprint_owned_table(current_ruleset)
    except (OwnershipInspectionError, FirewallFingerprintError) as exc:
        raise FirewallRollbackPlanError(f"Aktuální nftables stav nelze ověřit: {exc}") from exc

    if ownership.get("status") != "owned":
        raise FirewallRollbackPlanError("Cílová tabulka není přesně vlastněná router-control.")
    if (
        live["sha256"] != fingerprint_evidence["sha256"]
        or live["object_count"] != fingerprint_evidence["object_count"]
    ):
        raise FirewallRollbackPlanError("Cílová tabulka se od post-apply evidence změnila.")

    if snapshot["prior_state"] == "owned":
        try:
            restore_batch = build_atomic_restore_batch(snapshot)
        except FirewallRestoreBatchError as exc:
            raise FirewallRollbackPlanError(
                f"Snapshot nelze převést na bezpečnou atomickou obnovu: {exc}"
            ) from exc
        return {
            "schema": 1,
            "transaction_id": transaction_id,
            "snapshot_id": snapshot_id,
            "family": TABLE_FAMILY,
            "table": TABLE_NAME,
            "owner_marker": OWNER_MARKER,
            "prior_state": "owned",
            "operation": "restore_exact_owned_table",
            "expected_current_sha256": live["sha256"],
            "expected_current_object_count": live["object_count"],
            "nftables_batch": restore_batch,
            "nftables_command": None,
            "application_allowed": False,
            "rollback_allowed": False,
            "applied": False,
            "mutated": False,
            "limitations": [
                "Jde pouze o read-only plán; dávka nebyla spuštěna.",
                "Worker musí znovu ověřit marker a fingerprint pod transakčním zámkem.",
                "Dávka nahrazuje výhradně inet router_control_zones v jedné nft transakci.",
                "Post-restore stav musí být znovu načten a kanonicky ověřen.",
            ],
        }
    if snapshot["prior_state"] != "absent":
        raise FirewallRollbackPlanError("Snapshot má nepodporovaný předchozí stav.")

    return {
        "schema": 1,
        "transaction_id": transaction_id,
        "snapshot_id": snapshot_id,
        "family": TABLE_FAMILY,
        "table": TABLE_NAME,
        "owner_marker": OWNER_MARKER,
        "prior_state": "absent",
        "operation": "remove_exact_owned_table",
        "expected_current_sha256": live["sha256"],
        "expected_current_object_count": live["object_count"],
        "nftables_batch": f"delete table {TABLE_FAMILY} {TABLE_NAME}\\n",
        "nftables_command": None,
        "application_allowed": False,
        "rollback_allowed": False,
        "applied": False,
        "mutated": False,
        "limitations": [
            "Jde pouze o read-only plán; neprovádí žádnou změnu.",
            "Plán musí worker znovu ověřit pod společným transakčním zámkem.",
            "Worker musí ověřit marker a fingerprint bezprostředně před atomickou operací.",
            "Obnova dříve existující tabulky není podporována.",
        ],
    }
