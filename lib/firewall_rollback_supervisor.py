"""Supervised process boundary for the check-only firewall rollback worker.

The child receives only trusted local configuration and a transaction UUID.
Its result channel is length-bounded; timeout, crash, malformed output and
oversized output all fail closed. This module does not enable firewall changes.
"""
from __future__ import annotations

import json
import multiprocessing
import time
import uuid
from typing import Any, Callable

MAX_WORKER_RESPONSE_BYTES = 1024
DEFAULT_WORKER_TIMEOUT_SECONDS = 35.0
MAX_WORKER_TIMEOUT_SECONDS = 60.0


class FirewallRollbackSupervisorError(RuntimeError):
    """The isolated check-only worker did not complete safely."""


def _terminate_process(process: Any) -> bool:
    """Stop and reap a child, escalating to kill when terminate does not work."""
    if not process.is_alive():
        process.join(timeout=0)
        return not process.is_alive()
    try:
        process.terminate()
    except ProcessLookupError:
        pass
    process.join(timeout=1.0)
    if process.is_alive():
        kill = getattr(process, "kill", None)
        try:
            if callable(kill):
                kill()
            else:
                process.terminate()
        except ProcessLookupError:
            pass
        process.join(timeout=1.0)
    return not process.is_alive()


def _run_bounded_process(
    target: Callable[..., None],
    args: tuple[Any, ...],
    *,
    timeout: float,
    after_child_exit: Callable[[], None] | None = None,
) -> bytes:
    """Run one spawn-isolated child and receive one strictly bounded message.

    Kept private so production callers cannot select an executable or command;
    the public wrapper below always supplies the fixed module-level entrypoint.
    """
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or timeout <= 0
        or timeout > MAX_WORKER_TIMEOUT_SECONDS
    ):
        raise FirewallRollbackSupervisorError("Časový limit izolovaného workeru není platný.")

    context = multiprocessing.get_context("spawn")
    receiver, sender = context.Pipe(duplex=False)
    process = context.Process(target=target, args=(sender, *args))
    started = False
    try:
        process.start()
        started = True
        sender.close()
        deadline = time.monotonic() + float(timeout)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise FirewallRollbackSupervisorError(
                    "Izolovaný rollback worker překročil časový limit."
                )
            if receiver.poll(min(0.05, remaining)):
                try:
                    payload = receiver.recv_bytes(MAX_WORKER_RESPONSE_BYTES)
                except (EOFError, OSError) as exc:
                    raise FirewallRollbackSupervisorError(
                        "Izolovaný worker vrátil neplatnou nebo příliš velkou odpověď."
                    ) from exc
                process.join(timeout=1.0)
                if process.is_alive():
                    raise FirewallRollbackSupervisorError(
                        "Worker odeslal odpověď, ale bezpečně se neukončil."
                    )
                if process.exitcode != 0:
                    raise FirewallRollbackSupervisorError(
                        "Izolovaný worker skončil s chybou."
                    )
                return payload
            if not process.is_alive():
                process.join(timeout=0)
                raise FirewallRollbackSupervisorError(
                    "Izolovaný worker skončil bez úplné odpovědi."
                )
    except FirewallRollbackSupervisorError:
        raise
    except Exception as exc:
        raise FirewallRollbackSupervisorError(
            "Izolovaný rollback worker nelze spustit nebo obsloužit."
        ) from exc
    finally:
        try:
            receiver.close()
        except OSError:
            pass
        try:
            sender.close()
        except OSError:
            pass
        if started:
            stopped = False
            try:
                stopped = _terminate_process(process)
            except Exception:
                stopped = False
            if stopped and after_child_exit is not None:
                try:
                    after_child_exit()
                except Exception as exc:
                    raise FirewallRollbackSupervisorError(
                        "Po ukončení potomka nelze bezpečně uzavřít jeho progress záznam."
                    ) from exc


def _worker_process_entry(
    connection: Any,
    snapshot_directory: str,
    watchdog_directory: str,
    transaction_id: str,
    expected_uid: int,
) -> None:
    """Fixed child entrypoint; never accepts a caller-selected callback."""
    try:
        from lib.firewall_rollback_worker import run_firewall_rollback_worker_check

        report = run_firewall_rollback_worker_check(
            snapshot_directory,
            watchdog_directory,
            transaction_id=transaction_id,
            expected_uid=expected_uid,
        )
        verified = (
            isinstance(report, dict)
            and report.get("transaction_id") == transaction_id
            and report.get("worker_mode") == "check_only"
            and report.get("progress_phase") == "CHECK_ONLY_VERIFIED"
            and report.get("preflight_verified") is True
            and report.get("journal_changed") is False
            and report.get("nftables_mutated") is False
            and report.get("rollback_allowed") is False
            and report.get("application_allowed") is False
            and report.get("worker_ready") is False
        )
        status = "verified" if verified else "failed_locked"
    except Exception:
        status = "failed_locked"

    payload = json.dumps(
        {"schema": 1, "transaction_id": transaction_id, "status": status},
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")
    try:
        if len(payload) <= MAX_WORKER_RESPONSE_BYTES:
            connection.send_bytes(payload)
    finally:
        connection.close()


def _decode_worker_response(payload: bytes, transaction_id: str) -> dict[str, Any]:
    """Decode and validate the supervisor's small, versioned response."""
    try:
        result = json.loads(payload.decode("ascii"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise FirewallRollbackSupervisorError(
            "Izolovaný worker vrátil neplatný formát odpovědi."
        ) from exc
    if (
        not isinstance(result, dict)
        or set(result) != {"schema", "transaction_id", "status"}
        or type(result.get("schema")) is not int
        or result["schema"] != 1
        or result.get("transaction_id") != transaction_id
        or result.get("status") not in {"verified", "failed_locked"}
    ):
        raise FirewallRollbackSupervisorError(
            "Izolovaný worker nepotvrdil bezpečný check-only výsledek."
        )
    return result


def run_isolated_firewall_rollback_worker_check(
    snapshot_directory: str,
    watchdog_directory: str,
    *,
    transaction_id: str,
    expected_uid: int = 0,
    timeout: float = DEFAULT_WORKER_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Run the fixed check-only worker in a bounded, spawn-isolated process."""
    if not isinstance(transaction_id, str):
        raise FirewallRollbackSupervisorError("ID rollback transakce není platné.")
    try:
        normalized = str(uuid.UUID(transaction_id))
    except (ValueError, TypeError, AttributeError) as exc:
        raise FirewallRollbackSupervisorError("ID rollback transakce není platné.") from exc
    if normalized != transaction_id:
        raise FirewallRollbackSupervisorError("ID rollback transakce není kanonické.")
    if not isinstance(snapshot_directory, str) or not isinstance(watchdog_directory, str):
        raise FirewallRollbackSupervisorError("Cesty rollback úložiště nejsou platné.")
    if type(expected_uid) is not int or expected_uid < 0:
        raise FirewallRollbackSupervisorError("UID rollback úložiště není platné.")

    from lib.firewall_rollback_progress import recover_check_only_progress_after_supervisor_restart

    previous = recover_check_only_progress_after_supervisor_restart(
        watchdog_directory, transaction_id=normalized, expected_uid=expected_uid,
    )
    if previous is not None:
        raise FirewallRollbackSupervisorError(
            "Předchozí check-only pokus již existuje; automatické opakování je zakázáno."
        )

    def close_abandoned_attempt() -> None:
        from lib.firewall_rollback_progress import (
            mark_check_only_progress_failed_after_child_exit,
        )

        mark_check_only_progress_failed_after_child_exit(
            watchdog_directory,
            transaction_id=normalized,
            expected_uid=expected_uid,
        )

    payload = _run_bounded_process(
        _worker_process_entry,
        (snapshot_directory, watchdog_directory, normalized, expected_uid),
        timeout=timeout,
        after_child_exit=close_abandoned_attempt,
    )
    result = _decode_worker_response(payload, normalized)
    if result["status"] != "verified":
        raise FirewallRollbackSupervisorError(
            "Izolovaný worker nepotvrdil bezpečný check-only výsledek."
        )
    return {
        "transaction_id": normalized,
        "worker_mode": "check_only",
        "progress_phase": "CHECK_ONLY_VERIFIED",
        "preflight_verified": True,
        "journal_changed": False,
        "nftables_mutated": False,
        "rollback_allowed": False,
        "application_allowed": False,
        "worker_ready": False,
    }
