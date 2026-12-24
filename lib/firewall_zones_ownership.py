"""Read-only ownership inspection for the router-control nftables table.

Ownership is proven by the exact first baseline rule, not by table comments.
This module never applies, deletes, or modifies nftables objects.
"""
from __future__ import annotations

from typing import Any

TABLE_FAMILY = "inet"
TABLE_NAME = "router_control_zones"
CHAIN_NAME = "zone_forward"
OWNER_MARKER = "router-control;owner=router-control;schema=1"
MARKER_PREFIX = "router-control;owner=router-control;"


class OwnershipInspectionError(ValueError):
    """The nftables JSON cannot be interpreted safely."""


def _is_baseline_rule(rule: dict[str, Any]) -> bool:
    expected_expr = [
        {"match": {
            "left": {"ct": {"key": "state"}},
            "op": "in",
            "right": {"set": ["established", "related"]},
        }},
        {"accept": None},
    ]
    return (
        rule.get("family") == TABLE_FAMILY
        and rule.get("table") == TABLE_NAME
        and rule.get("chain") == CHAIN_NAME
        and rule.get("expr") == expected_expr
        and rule.get("comment") == OWNER_MARKER
    )


def inspect_table_ownership(ruleset: dict[str, Any]) -> dict[str, Any]:
    """Classify the target table using its exact first baseline rule.

    The marker must be on the first rule of the regular zone_forward chain.
    Table comments are deliberately ignored because Bookworm nftables JSON
    does not expose them consistently.
    """
    if not isinstance(ruleset, dict) or not isinstance(ruleset.get("nftables"), list):
        raise OwnershipInspectionError("Neplatná struktura nftables JSON.")

    tables = []
    chains = []
    rules = []
    for entry in ruleset["nftables"]:
        if not isinstance(entry, dict) or len(entry) != 1:
            raise OwnershipInspectionError("Nejednoznačná položka nftables JSON.")
        kind, obj = next(iter(entry.items()))
        if not isinstance(obj, dict):
            raise OwnershipInspectionError(f"Neplatný objekt {kind} v nftables JSON.")
        if kind == "table":
            family, name = obj.get("family"), obj.get("name")
            if not isinstance(family, str) or not isinstance(name, str):
                raise OwnershipInspectionError("Objekt table nemá platnou rodinu a název.")
            if family == TABLE_FAMILY and name == TABLE_NAME:
                tables.append(obj)
        elif kind == "chain":
            if obj.get("family") == TABLE_FAMILY and obj.get("table") == TABLE_NAME:
                chains.append(obj)
        elif kind == "rule":
            if obj.get("family") == TABLE_FAMILY and obj.get("table") == TABLE_NAME:
                rules.append(obj)

    if not tables:
        return {
            "status": "absent", "owned": False, "safe_to_create_later": True,
            "reason": "Cílová tabulka neexistuje; tento inspector nic nevytváří.",
        }
    if len(tables) != 1:
        raise OwnershipInspectionError("Cílová tabulka se ve výstupu vyskytuje vícekrát.")

    target_chains = [chain for chain in chains if chain.get("name") == CHAIN_NAME]
    if len(target_chains) != 1:
        return {
            "status": "unknown_unmarked", "owned": False, "safe_to_create_later": False,
            "reason": "Vlastnický chain chybí nebo není jednoznačný.",
        }
    if any(key in target_chains[0] for key in ("hook", "type", "policy", "dev")):
        return {
            "status": "unknown_unmarked", "owned": False, "safe_to_create_later": False,
            "reason": "Vlastnický chain není očekávaný neaktivní regular chain.",
        }

    chain_rules = [rule for rule in rules if rule.get("chain") == CHAIN_NAME]
    marker_rules = [rule for rule in rules if rule.get("comment") == OWNER_MARKER]
    marker_like = [
        rule for rule in rules
        if isinstance(rule.get("comment"), str)
        and rule["comment"].startswith(MARKER_PREFIX)
    ]
    if len(marker_rules) > 1 or len(marker_like) > 1:
        raise OwnershipInspectionError("Vlastnický marker je duplicitní nebo nejednoznačný.")
    if not chain_rules or not _is_baseline_rule(chain_rules[0]):
        status = ("unknown_marker" if marker_like else\n                  "foreign" if chain_rules and chain_rules[0].get("comment") else\n                  "unknown_unmarked")
        return {
            "status": status, "owned": False, "safe_to_create_later": False,
            "reason": "První pravidlo chainu neodpovídá přesnému vlastnickému baseline markeru.",
        }
    if len(marker_rules) != 1 or marker_rules[0] is not chain_rules[0]:
        raise OwnershipInspectionError("Vlastnický marker není výhradně na prvním baseline pravidle.")

    return {
        "status": "owned", "owned": True, "safe_to_create_later": False,
        "reason": "První pravidlo neaktivního chainu odpovídá přesnému vlastnickému markeru a výrazu.",
    }


def inspect_ruleset_ownership(ruleset: dict[str, Any]) -> dict[str, Any]:
    """Return a read-only ownership report; never authorizes application."""
    result = inspect_table_ownership(ruleset)
    return {
        **result, "family": TABLE_FAMILY, "table": TABLE_NAME,
        "application_allowed": False, "applied": False, "mutated": False,
    }
