"""Check-only process boundary for the future firewall rollback worker.

This module deliberately does not transition the journal or apply nftables.
It is a narrow executable-facing wrapper around the read-only preflight. A
future mutating service must not be enabled until its separate privilege,
apply/rollback lifecycle, crash recovery, and post-restore verification are reviewed.
"""
from __future__ import annotations
import uuid
from typing import Any, Callable

from lib.firewall_rollback_progress import (
    FirewallRollbackProgressError,
    advance_rollback_progress,
    create_rollback_progress,
    read_current_process_identity,
)
from lib.firewall_rollback_preflight import (
    FirewallRollbackPreflightError,
    verify_firewall_rollback_preflight,
)


class FirewallRollbackWorkerError(RuntimeError):
    """The check-only worker could not establish a safe preflight result."""


_REQUIRED_TRUE = (
    "journal_verified",
    "snapshot_verified",
    "fingerprint_verified",
    "batch_check_verified",
    "rollback_preflight_verified",
)
_REQUIRED_FALSE = (
    "rollback_worker_ready",
    "rollback_allowed",
    "application_allowed",
    "nftables_mutated",
    "journal_changed",
)


def _validate_transaction_id(value: str) -> str:
    if not isinstance(value, str):
        raise FirewallRollbackWorkerError("Neplatné ID rollback transakce.")
    try:
        normalized = str(uuid.UUID(value))
    except (ValueError, TypeError, AttributeError) as exc:
        raise FirewallRollbackWorkerError(
            "Neplatné ID rollback transakce."
        ) from exc
    if normalized != value.lower():
        raise FirewallRollbackWorkerError(
            "ID rollback transakce nemá kanonický formát."
        )
    return normalized


def _validate_preflight_report(
    report: Any, transaction_id: str
) -> dict[str, Any]:
    if not isinstance(report, dict):
        raise FirewallRollbackWorkerError("Preflight vrátil neplatný report.")
    if report.get("transaction_id") != transaction_id:
        raise FirewallRollbackWorkerError(
            "Preflight vrátil jinou rollback transakci."
        )
    for key in _REQUIRED_TRUE:
        if report.get(key) is not True:
            raise FirewallRollbackWorkerError(
                "Preflight nepotvrdil všechny bezpečnostní kontroly."
            )
    for key in _REQUIRED_FALSE:
        if report.get(key) is not False:
            raise FirewallRollbackWorkerError(
                "Preflight překročil povolený check-only režim."
            )
    if report.get("next_step") != "design_mutating_worker_after_security_review":
        raise FirewallRollbackWorkerError(
            "Preflight vrátil neočekávaný další krok."
        )
    if report.get("journal_state") != "ROLLBACK_REQUIRED":
        raise FirewallRollbackWorkerError(
            "Worker smí kontrolovat pouze stav ROLLBACK_REQUIRED."
        )
    if report.get("rollback_reason") not in {"deadline_expired", "boot_changed"}:
        raise FirewallRollbackWorkerError("Důvod rollbacku není podporován.")
    if report.get("prior_state") not in {"absent", "owned"}:
        raise FirewallRollbackWorkerError("Předchozí stav firewallu není podporován.")
    check = report.get("batch_check")
    if (
        not isinstance(check, dict)
        or check.get("checked") is not True
        or check.get("applied") is not False
        or check.get("mutated") is not False
        or check.get("command") != ["nft", "-c", "-f", "-"]
    ):
        raise FirewallRollbackWorkerError(
            "Check-only výsledek nftables není bezpečný."
        )
    return report


def run_firewall_rollback_worker_check(
    snapshot_directory: str,
    watchdog_directory: str,
    *,
    transaction_id: str,
    expected_uid: int = 0,
    preflight: Callable[..., dict[str, Any]] = verify_firewall_rollback_preflight,
) -> dict[str, Any]:
    """Run one read-only worker check and return a deliberately small report.

    The preflight owns lock acquisition and releases it before this function
    returns. This wrapper never writes the journal, invokes nftables directly,
    or returns a restore batch to its caller.
    """
    txid = _validate_transaction_id(transaction_id)
    if type(expected_uid) is not int or expected_uid < 0:
        raise FirewallRollbackWorkerError("Neplatné UID rollback úložiště.")

    attempt_id = str(uuid.uuid4())
    try:
        create_rollback_progress(
            watchdog_directory,
            transaction_id=txid,
            attempt_id=attempt_id,
            expected_uid=expected_uid,
            worker_identity=read_current_process_identity(),
        )
    except FirewallRollbackProgressError as exc:
        raise FirewallRollbackWorkerError(
            "Worker nemůže bezpečně založit trvalý záznam pokusu."
        ) from exc

    try:
        report = preflight(
            snapshot_directory,
            watchdog_directory,
            transaction_id=txid,
            expected_uid=expected_uid,
        )
        verified = _validate_preflight_report(report, txid)
    except Exception as exc:
        try:
            advance_rollback_progress(
                watchdog_directory,
                transaction_id=txid,
                attempt_id=attempt_id,
                expected_phase="CHECK_STARTED",
                new_phase="FAILED_LOCKED",
                expected_sequence=0,
                expected_uid=expected_uid,
            )
        except FirewallRollbackProgressError as progress_exc:
            raise FirewallRollbackWorkerError(
                "Kontrola selhala a progress záznam nelze bezpečně uzavřít."
            ) from progress_exc
        raise FirewallRollbackWorkerError(
            "Check-only worker odmítl pokračovat; firewall nebyl změněn."
        ) from exc

    try:
        advance_rollback_progress(
            watchdog_directory,
            transaction_id=txid,
            attempt_id=attempt_id,
            expected_phase="CHECK_STARTED",
            new_phase="CHECK_ONLY_VERIFIED",
            expected_sequence=0,
            expected_uid=expected_uid,
        )
    except FirewallRollbackProgressError as exc:
        raise FirewallRollbackWorkerError(
            "Kontrola proběhla, ale její trvalý výsledek nelze bezpečně potvrdit."
        ) from exc
    return {
        "transaction_id": txid,
        "attempt_id": attempt_id,
        "progress_phase": "CHECK_ONLY_VERIFIED",
        "worker_mode": "check_only",
        "preflight_verified": True,
        "journal_state": verified["journal_state"],
        "rollback_reason": verified["rollback_reason"],
        "prior_state": verified["prior_state"],
        "nftables_check_verified": True,
        "journal_changed": False,
        "nftables_mutated": False,
        "rollback_allowed": False,
        "application_allowed": False,
        "worker_ready": False,
        "next_step": "design_mutating_worker_after_security_review",
    }
