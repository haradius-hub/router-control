"""Read-only firewall watchdog checker.

Loads and evaluates one watchdog journal. It never writes journal state,
starts services, invokes commands, accesses nftables or performs rollback.
"""
from __future__ import annotations

import math
import time
from typing import Any

from lib.firewall_transaction_lock import (
    FirewallTransactionLockError,
    firewall_transaction_lock,
)
from lib.firewall_watchdog import WatchdogJournalError, evaluate_watchdog_journal
from lib.firewall_watchdog_store import WatchdogJournalStoreError, read_watchdog_journal

BOOT_ID_PATH = "/proc/sys/kernel/random/boot_id"


def _read_current_boot_id(path: str = BOOT_ID_PATH) -> str:
    """Read the kernel boot ID; malformed or unavailable values fail closed."""
    try:
        with open(path, "r", encoding="ascii") as handle:
            value = handle.read(128).strip()
    except (OSError, UnicodeError) as exc:
        raise WatchdogJournalError("Aktuální boot ID nelze načíst.") from exc
    if not value or len(value) > 64:
        raise WatchdogJournalError("Aktuální boot ID není platné.")
    return value


def _read_current_time() -> float:
    """Return a finite wall-clock timestamp or fail closed."""
    try:
        value = time.time()
    except Exception as exc:
        raise WatchdogJournalError("Systémový čas nelze bezpečně načíst.") from exc
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise WatchdogJournalError("Systémový čas není platný.")
    if not math.isfinite(value) or value < 0:
        raise WatchdogJournalError("Systémový čas není platný.")
    return float(value)


def _locked_report(reason: str, transaction_id: str | None = None) -> dict[str, Any]:
    return {
        "transaction_id": transaction_id,
        "state": "FAILED_LOCKED",
        "action": "STOP_AND_REQUIRE_ADMIN",
        "reason": reason,
        "journal_changed": False,
        "nftables_mutated": False,
        "rollback_executed": False,
    }


def check_watchdog_journal(
    directory: str,
    filename: str,
    *,
    current_boot_id: str | None = None,
    now: float | None = None,
    expected_uid: int = 0,
) -> dict[str, Any]:
    """Read, validate and evaluate a journal without changing system state.

    Current boot ID and time are injectable for deterministic tests.
    A failure to read or validate any required input returns a fail-closed
    report. No exception from journal parsing or OS reads escapes this API.
    """
    try:
        with firewall_transaction_lock(directory, expected_uid=expected_uid):
            journal = read_watchdog_journal(
                directory, filename, expected_uid=expected_uid
            )
            boot_id = _read_current_boot_id() if current_boot_id is None else current_boot_id
            timestamp = _read_current_time() if now is None else now
            return evaluate_watchdog_journal(
                journal, current_boot_id=boot_id, now=timestamp
            )
    except FirewallTransactionLockError:
        return _locked_report("transaction_lock_unavailable")
    except (WatchdogJournalStoreError, WatchdogJournalError):
        return _locked_report("journal_invalid")
    except (OSError, TypeError, ValueError, OverflowError):
        return _locked_report("journal_invalid")


def main(argv: list[str] | None = None) -> int:
    """Diagnostic CLI for the systemd read-only checker."""
    import argparse
    import json

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--directory",
        default="/var/lib/router-control/firewall-watchdog",
        help="Root-owned journal directory (default: %(default)s)",
    )
    parser.add_argument(
        "--filename",
        default="active.json",
        help="Journal filename (default: %(default)s)",
    )
    args = parser.parse_args(argv)
    report = check_watchdog_journal(args.directory, args.filename)
    print(json.dumps(report, ensure_ascii=False, sort_keys=True))
    action = report.get("action")
    if action in {"WAIT_FOR_ARM", "WAIT_FOR_CONFIRMATION", "NO_ACTION"}:
        return 0
    if action in {"ROLLBACK_REQUIRED", "CHECK_ROLLBACK_STATUS"}:
        return 2
    return 3


if __name__ == "__main__":
    raise SystemExit(main())
