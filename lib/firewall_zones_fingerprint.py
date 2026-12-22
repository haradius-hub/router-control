"""Canonical fingerprint of the complete router-control nftables table.

This module is pure and read-only. It does not apply, restore or authorize
firewall changes. A fingerprint is useful only when captured from a fresh,
validated post-apply ruleset and durably bound to its transaction.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any

from lib.firewall_zones_ownership import (
    OWNER_MARKER,
    TABLE_FAMILY,
    TABLE_NAME,
    OwnershipInspectionError,
    inspect_table_ownership,
)

FINGERPRINT_SCHEMA = 1
_SUPPORTED_OBJECT_KEYS = frozenset({
    "table", "chain", "rule", "set", "map", "element", "counter",
    "quota", "flowtable",
})


class FirewallFingerprintError(ValueError):
    """The target table cannot be fingerprinted unambiguously."""


def _canonical_json(value: Any) -> bytes:
    try:
        return json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise FirewallFingerprintError(
            "Cílovou tabulku nelze bezpečně kanonizovat."
        ) from exc


def fingerprint_owned_table(ruleset: dict[str, Any]) -> dict[str, Any]:
    """Return a stable digest for the complete, exactly owned target table.

    The input must be a fresh nftables JSON ruleset. Unknown object types that
    identify themselves as belonging to the target table are rejected rather
    than silently omitted from the digest.
    """
    if not isinstance(ruleset, dict) or not isinstance(ruleset.get("nftables"), list):
        raise FirewallFingerprintError("Neplatná struktura nftables JSON.")

    try:
        ownership = inspect_table_ownership(ruleset)
    except OwnershipInspectionError as exc:
        raise FirewallFingerprintError(
            f"Vlastnictví cílové tabulky nelze ověřit: {exc}"
        ) from exc
    if ownership["status"] != "owned":
        raise FirewallFingerprintError(
            "Fingerprint lze vytvořit pouze pro tabulku s přesným vlastnickým markerem."
        )

    objects: list[dict[str, Any]] = []
    for entry in ruleset["nftables"]:
        if not isinstance(entry, dict) or len(entry) != 1:
            raise FirewallFingerprintError(
                "Ruleset obsahuje nejednoznačnou položku nftables JSON."
            )
        key, obj = next(iter(entry.items()))
        if not isinstance(obj, dict):
            raise FirewallFingerprintError(
                "Objekt nftables nemá očekávanou strukturu."
            )
        belongs = (
            key == "table"
            and obj.get("family") == TABLE_FAMILY
            and obj.get("name") == TABLE_NAME
        ) or (
            key != "table"
            and obj.get("family") == TABLE_FAMILY
            and obj.get("table") == TABLE_NAME
        )
        if not belongs:
            continue
        if key not in _SUPPORTED_OBJECT_KEYS:
            raise FirewallFingerprintError(
                f"Nepodporovaný objekt cílové tabulky: {key}."
            )
        objects.append(entry)

    if not objects or not any(
        "table" in item and item["table"].get("comment") == OWNER_MARKER
        for item in objects
    ):
        raise FirewallFingerprintError(
            "Kompletní cílová tabulka nebo vlastnický marker chybí."
        )

    payload = {
        "schema": FINGERPRINT_SCHEMA,
        "family": TABLE_FAMILY,
        "table": TABLE_NAME,
        "owner_marker": OWNER_MARKER,
        "objects": objects,
    }
    digest = hashlib.sha256(_canonical_json(payload)).hexdigest()
    return {
        "schema": FINGERPRINT_SCHEMA,
        "family": TABLE_FAMILY,
        "table": TABLE_NAME,
        "sha256": digest,
        "object_count": len(objects),
        "application_allowed": False,
        "nftables_mutated": False,
    }
