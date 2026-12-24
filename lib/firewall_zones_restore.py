"""Strict read-only allowlist for the first restorable router-control table subset.

This module validates snapshot objects and produces deterministic JSON bytes.
It does not generate nftables commands, apply rules, or authorize rollback.
"""
from __future__ import annotations

import json
import re
from typing import Any

from lib.firewall_zones_ownership import OWNER_MARKER, TABLE_FAMILY, TABLE_NAME
from lib.firewall_zones_snapshot import (
    FirewallSnapshotError,
    validate_firewall_snapshot,
)

IFACE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,15}$")
MAX_RULES = 256
_ALLOWED_STATES = {
    ("established", "related"): "accept",
    ("invalid",): "drop",
}
_ALLOWED_L4PROTO = {"icmp", "icmpv6", "ipv6-icmp"}
_ALLOWED_TRANSPORT = {"tcp", "udp"}


class FirewallRestoreFormatError(ValueError):
    """Snapshot contains an object or expression outside the restore allowlist."""


def _fail(message: str) -> None:
    raise FirewallRestoreFormatError(message)


def _exact_keys(value: Any, required: set[str], optional: set[str] = set()) -> bool:
    return (
        isinstance(value, dict)
        and required.issubset(value)
        and set(value).issubset(required | optional)
    )


def _validate_match(expr: Any) -> str:
    if not _exact_keys(expr, {"match"}) or not isinstance(expr["match"], dict):
        _fail("Výraz pravidla není podporovaný match objekt.")
    match = expr["match"]
    if not _exact_keys(match, {"left", "op", "right"}):
        _fail("Match nemá přesná podporovaná pole.")
    left, op, right = match["left"], match["op"], match["right"]
    if not isinstance(left, dict) or len(left) != 1:
        _fail("Levá strana match není podporovaný výraz.")

    if left == {"ct": {"key": "state"}}:
        if op != "in":
            _fail("Conntrack state musí používat operátor in.")
        if isinstance(right, str):
            states = (right,)
        elif isinstance(right, list) and right:
            states = tuple(right)
        else:
            _fail("Conntrack state musí být řetězec nebo neprázdné JSON pole.")
        if any(not isinstance(item, str) for item in states):
            _fail("Conntrack state obsahuje neplatnou hodnotu.")
        if states not in _ALLOWED_STATES:
            _fail("Conntrack state není součástí počáteční allowlist.")
        return "ct_state:" + ",".join(states)

    if left in ({"meta": {"key": "iifname"}}, {"meta": {"key": "oifname"}}):
        if op != "==" or not isinstance(right, str) or not IFACE_RE.fullmatch(right):
            _fail("Rozhraní musí být přesná shoda se syntakticky platným názvem.")
        return "iifname" if left == {"meta": {"key": "iifname"}} else "oifname"

    if left == {"meta": {"key": "l4proto"}}:
        if op != "==":
            _fail("L4 protokol musí používat přesnou shodu.")
        if isinstance(right, str):
            if right not in (_ALLOWED_L4PROTO | _ALLOWED_TRANSPORT):
                _fail("L4 protokol není v allowlistu.")
        elif type(right) is int:
            if right not in {1, 6, 17, 58}:
                _fail("Číselný L4 protokol není v allowlistu.")
        else:
            _fail("L4 protokol má nepodporovaný JSON typ.")
        return "l4proto"

    if left in (
        {"payload": {"protocol": "tcp", "field": "dport"}},
        {"payload": {"protocol": "udp", "field": "dport"}},
    ):
        protocol = left["payload"]["protocol"]
        if (
            op != "==" or not _exact_keys(right, {"set"})
            or not isinstance(right["set"], list)
            or not 1 <= len(right["set"]) <= 32
        ):
            _fail("Cílové porty musí používat neprázdnou JSON set množinu a operátor ==.")
        ports = right["set"]
        if any(type(port) is not int or not 1 <= port <= 65535 for port in ports):
            _fail("Cílový port musí být celé číslo 1–65535.")
        if len(set(ports)) != len(ports):
            _fail("Cílové porty se nesmí opakovat.")
        return protocol + "_dport"

    _fail("Levá strana match není součástí počáteční allowlist.")


def _validate_rule(rule: Any) -> dict[str, Any]:
    required = {"family", "table", "chain", "expr"}
    if not _exact_keys(rule, required, {"handle", "comment"}):
        _fail("Pravidlo obsahuje nepovolená nebo chybějící pole.")
    if rule["family"] != TABLE_FAMILY or rule["table"] != TABLE_NAME:
        _fail("Pravidlo odkazuje mimo vlastněnou tabulku.")
    if rule["chain"] != "zone_forward":
        _fail("Pravidlo odkazuje na nepodporovaný chain.")
    if "handle" in rule and (type(rule["handle"]) is not int or rule["handle"] < 0):
        _fail("Handle pravidla má neplatný typ nebo hodnotu.")
    if "comment" in rule and (
        not isinstance(rule["comment"], str) or len(rule["comment"]) > 120
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in rule["comment"])
    ):
        _fail("Komentář pravidla není bezpečný.")

    expr = rule["expr"]
    if not isinstance(expr, list) or not 1 <= len(expr) <= 4:
        _fail("Pravidlo má nepodporovaný počet výrazů.")
    if expr == [{"drop": None}]:
        normalized = {
            "family": TABLE_FAMILY, "table": TABLE_NAME,
            "chain": "zone_forward", "expr": expr,
        }
        if "comment" in rule:
            normalized["comment"] = rule["comment"]
        return normalized

    if len(expr) == 2 and isinstance(expr[0], dict) and "match" in expr[0]:
        kind = _validate_match(expr[0])
        verdict = expr[1]
        if not isinstance(verdict, dict) or len(verdict) != 1:
            _fail("Pravidlo musí končit jediným verdict výrazem.")
        if kind == "ct_state:established,related" and verdict != {"accept": None}:
            _fail("Established/related pravidlo musí končit accept.")
        if kind == "ct_state:invalid" and verdict != {"drop": None}:
            _fail("Invalid conntrack pravidlo musí končit drop.")
        if kind not in {"ct_state:established,related", "ct_state:invalid"}:
            _fail("Samostatný match není podporovaný typ pravidla.")
        normalized = {"family": TABLE_FAMILY, "table": TABLE_NAME,
                      "chain": "zone_forward", "expr": expr}
        if "comment" in rule:
            normalized["comment"] = rule["comment"]
        return normalized

    if len(expr) not in (3, 4):
        _fail("Zónové pravidlo musí mít dvě rozhraní, volitelný match a verdict.")
    if _validate_match(expr[0]) != "iifname" or _validate_match(expr[1]) != "oifname":
        _fail("Zónové pravidlo musí nejprve ověřit iifname a oifname.")
    if expr[0]["match"]["right"] == expr[1]["match"]["right"]:
        _fail("Zdrojové a cílové rozhraní zónového pravidla musí být různá.")

    if len(expr) == 4:
        optional_kind = _validate_match(expr[2])
        if optional_kind not in {"tcp_dport", "udp_dport", "l4proto"}:
            _fail("Volitelný match není podporovaný transportní nebo ICMP match.")
    if expr[-1] != {"accept": None}:
        _fail("Povolené zónové pravidlo musí končit accept.")

    normalized = {
        "family": TABLE_FAMILY,
        "table": TABLE_NAME,
        "chain": "zone_forward",
        "expr": expr,
    }
    if "comment" in rule:
        normalized["comment"] = rule["comment"]
    return normalized


def canonicalize_restorable_snapshot(snapshot: Any) -> bytes:
    """Validate and canonicalize only table/regular-chain/allowlisted-rule data.

    Runtime handles are deliberately removed. Array order is preserved because
    nftables rule order is semantically significant. No nftables command is
    emitted and no state is changed.
    """
    try:
        validate_firewall_snapshot(snapshot)
    except FirewallSnapshotError as exc:
        raise FirewallRestoreFormatError(
            f"Snapshot neprošel základní validací: {exc}"
        ) from exc

    if snapshot["prior_state"] != "owned":
        _fail("Allowlist restore formátu se vztahuje pouze na prior_state=owned.")

    objects = snapshot["objects"]
    if not isinstance(objects, list) or not 2 <= len(objects) <= MAX_RULES + 5:
        _fail("Snapshot má nepodporovaný počet objektů.")

    canonical: list[dict[str, Any]] = []
    table_count = chain_count = rule_count = 0
    phase = 0
    for entry in objects:
        if not isinstance(entry, dict) or len(entry) != 1:
            _fail("Snapshot obsahuje nejednoznačný nftables objekt.")
        kind, obj = next(iter(entry.items()))
        if not isinstance(obj, dict):
            _fail("Snapshot obsahuje objekt bez slovníkové struktury.")

        if kind == "table":
            if phase != 0:
                _fail("Tabulka musí být prvním objektem snapshotu.")
            if not _exact_keys(obj, {"family", "name"}, {"handle"}):
                _fail("Tabulka obsahuje nepovolená nebo chybějící pole.")
            if (obj["family"], obj["name"]) != (TABLE_FAMILY, TABLE_NAME):
                _fail("Tabulka nemá přesnou identitu.")
            if "handle" in obj and (type(obj["handle"]) is not int or obj["handle"] < 0):
                _fail("Handle tabulky má neplatný typ nebo hodnotu.")
            canonical.append({"table": {
                "family": TABLE_FAMILY, "name": TABLE_NAME
            }})
            table_count += 1
            phase = 1
        elif kind == "chain":
            if phase not in (1, 2):
                _fail("Chain se vyskytuje v nepodporovaném pořadí.")
            if not _exact_keys(obj, {"family", "table", "name"}, {"handle"}):
                _fail("Chain obsahuje nepovolená nebo chybějící pole.")
            if (obj["family"], obj["table"], obj["name"]) != (
                TABLE_FAMILY, TABLE_NAME, "zone_forward"
            ):
                _fail("Snapshot obsahuje jiný než podporovaný regular chain.")
            if "handle" in obj and (type(obj["handle"]) is not int or obj["handle"] < 0):
                _fail("Handle chainu má neplatný typ nebo hodnotu.")
            canonical.append({"chain": {
                "family": TABLE_FAMILY, "table": TABLE_NAME, "name": "zone_forward"
            }})
            chain_count += 1
            phase = 2
        elif kind == "rule":
            if phase not in (2, 3):
                _fail("Pravidlo se vyskytuje před podporovaným chainem.")
            canonical.append({"rule": _validate_rule(obj)})
            rule_count += 1
            if rule_count > MAX_RULES + 3:
                _fail("Snapshot překračuje maximální počet pravidel.")
            phase = 3
        else:
            _fail(f"Objekt {kind} není součástí počáteční restore allowlist.")

    if table_count != 1 or chain_count != 1:
        _fail("Snapshot musí obsahovat přesně jednu tabulku a jeden chain.")
    if rule_count < 3:
        _fail("Snapshot musí obsahovat základní conntrack pravidla a výchozí drop.")
    normalized_rules = [item["rule"] for item in canonical if "rule" in item]
    expected_established = [
        {"match": {
            "left": {"ct": {"key": "state"}},
            "op": "in",
            "right": ["established", "related"],
        }},
        {"accept": None},
    ]
    expected_invalid = [
        {"match": {
            "left": {"ct": {"key": "state"}},
            "op": "in",
            "right": "invalid",
        }},
        {"drop": None},
    ]
    if normalized_rules[0]["expr"] != expected_established:
        _fail("První pravidlo musí povolit pouze established/related.")
    if normalized_rules[0].get("comment") != OWNER_MARKER:
        _fail("První baseline pravidlo nemá přesný vlastnický marker.")
    if any(rule.get("comment") == OWNER_MARKER for rule in normalized_rules[1:]):
        _fail("Vlastnický marker se smí vyskytovat pouze na prvním baseline pravidle.")
    if normalized_rules[1]["expr"] != expected_invalid:
        _fail("Druhé pravidlo musí zahodit pouze invalid conntrack stav.")
    if normalized_rules[-1]["expr"] != [{"drop": None}]:
        _fail("Poslední pravidlo musí být výchozí drop.")
    for index, rule in enumerate(normalized_rules):
        if rule["expr"] == [{"drop": None}] and index != len(normalized_rules) - 1:
            _fail("Výchozí drop smí být pouze posledním pravidlem.")
        if index >= 2 and index < len(normalized_rules) - 1 and any(
            isinstance(item, dict) and "match" in item
            and isinstance(item["match"], dict)
            and item["match"].get("left") == {"ct": {"key": "state"}}
            for item in rule["expr"]
        ):
            _fail("Conntrack baseline pravidla nesmí být duplikována mezi zónovými pravidly.")

    payload = {
        "schema": 1,
        "family": TABLE_FAMILY,
        "table": TABLE_NAME,
        "owner_marker": OWNER_MARKER,
        "objects": canonical,
    }
    try:
        return json.dumps(
            payload, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise FirewallRestoreFormatError("Snapshot nelze kanonizovat.") from exc
