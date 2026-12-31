"""Strict, non-authorizing IPC request decoder for the future rollback check process.

This module only validates a bounded check-only request. It does not open files,
acquire privileges, invoke nftables, or authorize firewall mutation.
"""
from __future__ import annotations

import json
import uuid
from typing import Any

MAX_REQUEST_BYTES = 4096
_REQUEST_FIELDS = frozenset({"schema", "operation", "transaction_id"})


class FirewallRollbackIPCError(ValueError):
    """An IPC request is malformed, ambiguous, or outside the check-only scope."""


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise FirewallRollbackIPCError("IPC požadavek obsahuje duplicitní klíč.")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise FirewallRollbackIPCError("IPC požadavek obsahuje nepovolenou číselnou konstantu.")


def decode_check_request(payload: bytes) -> dict[str, Any]:
    """Decode exactly one bounded JSON check-only request.

    The protocol deliberately accepts no paths, commands, nftables batches,
    credentials, capability flags, or caller-selected modes.
    """
    if not isinstance(payload, bytes) or not payload:
        raise FirewallRollbackIPCError("IPC požadavek musí být neprázdný byte stream.")
    if len(payload) > MAX_REQUEST_BYTES:
        raise FirewallRollbackIPCError("IPC požadavek překračuje maximální velikost.")

    try:
        request = json.loads(
            payload.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except FirewallRollbackIPCError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise FirewallRollbackIPCError("IPC požadavek není platný UTF-8 JSON.") from exc

    if not isinstance(request, dict) or set(request) != _REQUEST_FIELDS:
        raise FirewallRollbackIPCError("IPC požadavek nemá přesně povolená pole.")
    if type(request["schema"]) is not int or request["schema"] != 1:
        raise FirewallRollbackIPCError("Verze IPC protokolu není podporována.")
    if request["operation"] != "check_only":
        raise FirewallRollbackIPCError("IPC operace není povolená.")
    transaction_id = request["transaction_id"]
    if not isinstance(transaction_id, str):
        raise FirewallRollbackIPCError("ID transakce v IPC požadavku není platné.")
    try:
        normalized = str(uuid.UUID(transaction_id))
    except (ValueError, TypeError, AttributeError) as exc:
        raise FirewallRollbackIPCError("ID transakce v IPC požadavku není platné.") from exc
    if normalized != transaction_id:
        raise FirewallRollbackIPCError("ID transakce v IPC požadavku není kanonické.")

    return {
        "schema": 1,
        "operation": "check_only",
        "transaction_id": normalized,
    }
