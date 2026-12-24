"""Deterministic atomic nftables batch builder for the strict restore allowlist.

The builder accepts only validated snapshots for the exact router-control table.
It emits an nft -f batch; it never executes nft or changes live state.
"""
from __future__ import annotations

import json
import re
from typing import Any

from lib.firewall_zones_ownership import TABLE_FAMILY, TABLE_NAME
from lib.firewall_zones_restore import (
    FirewallRestoreFormatError,
    canonicalize_restorable_snapshot,
)

IFACE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,15}$")


class FirewallRestoreBatchError(ValueError):
    """A validated snapshot could not be represented as a safe nft batch."""


def _quote(value: str) -> str:
    if not isinstance(value, str) or any(
        ord(ch) < 32 or ord(ch) == 127 for ch in value
    ):
        raise FirewallRestoreBatchError("Text nftables obsahuje řídicí znaky.")
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _match(expr: dict[str, Any]) -> str:
    match = expr["match"]
    left, op, right = match["left"], match["op"], match["right"]
    if left == {"ct": {"key": "state"}}:
        if op != "in":
            raise FirewallRestoreBatchError("Nepodporovaný conntrack operátor.")
        states = right if isinstance(right, list) else [right]
        return "ct state " + ",".join(states)
    if left in ({"meta": {"key": "iifname"}}, {"meta": {"key": "oifname"}}):
        if op != "==":
            raise FirewallRestoreBatchError("Nepodporovaný interface operátor.")
        key = "iifname" if "iifname" in left["meta"]["key"] else "oifname"
        if not isinstance(right, str) or not IFACE_RE.fullmatch(right):
            raise FirewallRestoreBatchError("Neplatný název rozhraní.")
        return key + " " + _quote(right)
    if left == {"meta": {"key": "l4proto"}}:
        if op != "==":
            raise FirewallRestoreBatchError("Nepodporovaný L4 operátor.")
        mapping = {1: "icmp", 58: "icmpv6",
                   "icmp": "icmp", "icmpv6": "icmpv6",
                   "ipv6-icmp": "icmpv6", "tcp": "tcp", "udp": "udp"}
        try:
            return "meta l4proto " + mapping[right]
        except (KeyError, TypeError):
            raise FirewallRestoreBatchError("Nepodporovaný L4 protokol.") from None
    if isinstance(left, dict) and left.get("payload", {}).get("field") == "dport":
        protocol = left["payload"].get("protocol")
        if protocol not in ("tcp", "udp") or op != "==":
            raise FirewallRestoreBatchError("Nepodporovaný portový match.")
        ports = right["set"]
        return protocol + " dport { " + ", ".join(str(port) for port in ports) + " }"
    raise FirewallRestoreBatchError("Výraz není součástí restore batch allowlistu.")


def _rule_line(rule: dict[str, Any]) -> str:
    expr = rule["expr"]
    if expr == [{"drop": None}]:
        body = "drop"
    elif len(expr) == 2 and isinstance(expr[0], dict) and "match" in expr[0]:
        body = _match(expr[0]) + (" accept" if expr[1] == {"accept": None} else " drop")
    else:
        parts = []
        for item in expr[:-1]:
            if not isinstance(item, dict) or "match" not in item:
                raise FirewallRestoreBatchError("Zónové pravidlo obsahuje nepodporovaný výraz.")
            parts.append(_match(item))
        if expr[-1] != {"accept": None}:
            raise FirewallRestoreBatchError("Zónové pravidlo musí končit accept.")
        body = " ".join(parts) + " accept"
    comment = rule.get("comment")
    if comment is not None:
        body += " comment " + _quote(comment)
    return f"add rule {TABLE_FAMILY} {TABLE_NAME} zone_forward {body}"


def build_atomic_restore_batch(snapshot: dict[str, Any]) -> str:
    """Return one atomic delete/recreate batch scoped to the owned table.

    The caller/worker must re-check ownership and fingerprint under the
    transaction lock immediately before passing this text to nft -f.
    """
    try:
        payload = json.loads(canonicalize_restorable_snapshot(snapshot))
    except (FirewallRestoreFormatError, json.JSONDecodeError) as exc:
        raise FirewallRestoreBatchError(f"Snapshot nelze bezpečně obnovit: {exc}") from exc

    lines = [
        f"delete table {TABLE_FAMILY} {TABLE_NAME}",
        f"add table {TABLE_FAMILY} {TABLE_NAME}",
        f"add chain {TABLE_FAMILY} {TABLE_NAME} zone_forward",
    ]
    for item in payload["objects"]:
        if "rule" in item:
            lines.append(_rule_line(item["rule"]))
        elif set(item) not in ({"table"}, {"chain"}):
            raise FirewallRestoreBatchError("Snapshot obsahuje nepovolený objekt.")
    return "\n".join(lines) + "\n"
