"""Pure fail-closed watchdog journal validation and decision logic.

This module performs no I/O, starts no services and never changes nftables.
"""
from __future__ import annotations

import math
import uuid
from typing import Any

WATCHDOG_SCHEMA = 1
WATCHDOG_STATES = frozenset({
    "PREPARED", "ARMED", "COMMITTED", "ROLLBACK_REQUIRED",
    "ROLLING_BACK", "ROLLED_BACK", "FAILED_LOCKED",
})
_REASON_CODES = frozenset({
    "prepared", "armed", "confirmed", "deadline_expired",
    "boot_changed", "rollback_started", "rollback_verified",
    "journal_invalid", "ownership_changed", "rollback_failed",
})


class WatchdogJournalError(ValueError):
    """The watchdog journal is malformed or cannot be trusted."""


def _timestamp(value: Any, field: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise WatchdogJournalError(f"Neplatný časový údaj: {field}.")
    if not math.isfinite(value) or value < 0:
        raise WatchdogJournalError(f"Neplatný časový údaj: {field}.")
    return float(value)


def validate_watchdog_journal(journal: Any) -> dict[str, Any]:
    """Validate a complete journal and return a shallow defensive copy."""
    fields = {
        "schema", "transaction_id", "state", "snapshot_id", "boot_id",
        "created_at", "deadline_at", "last_transition_at", "reason",
    }
    if not isinstance(journal, dict) or set(journal) != fields:
        raise WatchdogJournalError("Journal nemá přesně očekávaná pole.")
    if type(journal["schema"]) is not int or journal["schema"] != WATCHDOG_SCHEMA:
        raise WatchdogJournalError("Nepodporované schéma watchdog journalu.")
    for field in ("transaction_id", "snapshot_id"):
        value = journal[field]
        if not isinstance(value, str) or not value or len(value) > 128:
            raise WatchdogJournalError(f"Neplatné pole journalu: {field}.")
    if not isinstance(journal["state"], str) or journal["state"] not in WATCHDOG_STATES:
        raise WatchdogJournalError("Neznámý stav watchdog journalu.")
    if not isinstance(journal["boot_id"], str):
        raise WatchdogJournalError("Neplatný boot ID.")
    try:
        if str(uuid.UUID(journal["boot_id"])) != journal["boot_id"].lower():
            raise ValueError
    except (ValueError, AttributeError) as exc:
        raise WatchdogJournalError("Neplatný boot ID.") from exc
    created = _timestamp(journal["created_at"], "created_at")
    deadline = _timestamp(journal["deadline_at"], "deadline_at")
    changed = _timestamp(journal["last_transition_at"], "last_transition_at")
    if deadline <= created or changed < created:
        raise WatchdogJournalError("Časové údaje journalu nejsou konzistentní.")
    if not isinstance(journal["reason"], str) or journal["reason"] not in _REASON_CODES:
        raise WatchdogJournalError("Neznámý důvod stavu journalu.")
    return dict(journal)


def evaluate_watchdog_journal(
    journal: Any,
    *,
    current_boot_id: str,
    now: float,
) -> dict[str, Any]:
    """Return a read-only decision; never mutates the journal or applies rollback."""
    record = validate_watchdog_journal(journal)
    if not isinstance(current_boot_id, str):
        raise WatchdogJournalError("Neplatný aktuální boot ID.")
    try:
        current_boot_id = str(uuid.UUID(current_boot_id))
    except (ValueError, AttributeError) as exc:
        raise WatchdogJournalError("Neplatný aktuální boot ID.") from exc
    current_time = _timestamp(now, "now")

    state = record["state"]
    reason = None
    if state == "ARMED":
        if current_boot_id != record["boot_id"]:
            state, reason = "ROLLBACK_REQUIRED", "boot_changed"
        elif current_time >= record["deadline_at"]:
            state, reason = "ROLLBACK_REQUIRED", "deadline_expired"

    actions = {
        "PREPARED": "WAIT_FOR_ARM",
        "ARMED": "WAIT_FOR_CONFIRMATION",
        "COMMITTED": "NO_ACTION",
        "ROLLBACK_REQUIRED": "ROLLBACK_REQUIRED",
        "ROLLING_BACK": "CHECK_ROLLBACK_STATUS",
        "ROLLED_BACK": "NO_ACTION",
        "FAILED_LOCKED": "STOP_AND_REQUIRE_ADMIN",
    }
    return {
        "transaction_id": record["transaction_id"],
        "state": state,
        "action": actions[state],
        "reason": reason or record["reason"],
        "journal_changed": False,
        "nftables_mutated": False,
        "rollback_executed": False,
    }
