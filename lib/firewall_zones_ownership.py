"""Read-only ownership inspection for the router-control nftables table.

This module never applies, deletes, or modifies nftables objects.
"""
from __future__ import annotations

from typing import Any

TABLE_FAMILY = "inet"
TABLE_NAME = "router_control_zones"
OWNER_MARKER = "router-control;owner=router-control;schema=1"
MARKER_PREFIX = "router-control;owner=router-control;"


class OwnershipInspectionError(ValueError):
    """The nftables JSON cannot be interpreted safely."""


def inspect_table_ownership(ruleset: dict[str, Any]) -> dict[str, Any]:
    """Classify the target table from nft -j list ruleset output.

    A matching table name is never sufficient proof of ownership.
    """
    if not isinstance(ruleset, dict) or not isinstance(ruleset.get("nftables"), list):
        raise OwnershipInspectionError("Neplatná struktura nftables JSON.")

    matches: list[dict[str, Any]] = []
    for entry in ruleset["nftables"]:
        if not isinstance(entry, dict):
            raise OwnershipInspectionError("Neplatná položka nftables JSON.")
        if "table" not in entry:
            continue
        table = entry["table"]
        if not isinstance(table, dict):
            raise OwnershipInspectionError("Neplatný objekt table v nftables JSON.")
        family, name = table.get("family"), table.get("name")
        if not isinstance(family, str) or not isinstance(name, str):
            raise OwnershipInspectionError(
                "Objekt table nemá platnou rodinu a název; vlastnictví nelze určit."
            )
        if family == TABLE_FAMILY and name == TABLE_NAME:
            matches.append(table)

    if not matches:
        return {
            "status": "absent",
            "owned": False,
            "safe_to_create_later": True,
            "reason": "Cílová tabulka neexistuje; tento inspector nic nevytváří.",
        }

    if len(matches) != 1:
        raise OwnershipInspectionError("Cílová tabulka se ve výstupu vyskytuje vícekrát.")

    comment = matches[0].get("comment")
    if comment is None:
        return {
            "status": "unknown_unmarked",
            "owned": False,
            "safe_to_create_later": False,
            "reason": "Tabulka existuje bez vlastnického markeru; původ není znám.",
        }
    if not isinstance(comment, str):
        return {
            "status": "invalid_marker",
            "owned": False,
            "safe_to_create_later": False,
            "reason": "Vlastnický marker nemá očekávaný textový formát.",
        }
    if comment == OWNER_MARKER:
        return {
            "status": "owned",
            "owned": True,
            "safe_to_create_later": False,
            "reason": "Tabulka obsahuje přesný podporovaný vlastnický marker.",
        }
    if comment.startswith(MARKER_PREFIX):
        return {
            "status": "unknown_marker",
            "owned": False,
            "safe_to_create_later": False,
            "reason": "Tabulka obsahuje neznámou nebo nepodporovanou verzi markeru.",
        }
    return {
        "status": "foreign",
        "owned": False,
        "safe_to_create_later": False,
        "reason": "Tabulka obsahuje jiný komentář; nelze ji považovat za vlastněnou.",
    }


def inspect_ruleset_ownership(ruleset: dict[str, Any]) -> dict[str, Any]:
    """Return a read-only ownership report; never authorizes application."""
    result = inspect_table_ownership(ruleset)
    return {
        **result,
        "family": TABLE_FAMILY,
        "table": TABLE_NAME,
        "applied": False,
        "mutated": False,
        "application_allowed": False,
    }
