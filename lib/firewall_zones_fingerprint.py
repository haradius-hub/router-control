"""Canonical fingerprint of the complete router-control nftables table.

This module is read-only. It does not apply, restore or authorize firewall
changes. A captured fingerprint is not by itself proof that an apply occurred.
"""
from __future__ import annotations

import hashlib
import json
import subprocess
from typing import Any, Callable

from lib.firewall_zones_ownership import (
    OWNER_MARKER,
    TABLE_FAMILY,
    TABLE_NAME,
    OwnershipInspectionError,
    inspect_table_ownership,
)

FINGERPRINT_SCHEMA = 1
MAX_RULESET_JSON_BYTES = 4 * 1024 * 1024
DEFAULT_CAPTURE_TIMEOUT = 10
_SUPPORTED_OBJECT_KEYS = frozenset({
    "table", "chain", "rule", "set", "map", "element", "counter",
    "quota", "flowtable",
})


class FirewallFingerprintError(ValueError):
    """The target table cannot be fingerprinted unambiguously."""


Runner = Callable[..., subprocess.CompletedProcess[str]]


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


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise FirewallFingerprintError(
                "Výstup nftables obsahuje duplicitní JSON klíč."
            )
        result[key] = value
    return result


def _reject_nonfinite(value: str) -> None:
    raise FirewallFingerprintError(
        "Výstup nftables obsahuje nepovolenou číselnou hodnotu."
    )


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

    # Ownership was verified against the first exact baseline rule above.
    if not objects:
        raise FirewallFingerprintError("Kompletní cílová tabulka chybí.")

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


def capture_nftables_ruleset(
    *,
    runner: Runner = subprocess.run,
    timeout: int = DEFAULT_CAPTURE_TIMEOUT,
) -> dict[str, Any]:
    """Capture and strictly parse a fresh read-only nftables JSON ruleset.

    The returned ruleset is untrusted input. Callers must still validate exact
    ownership and scope before deriving any plan. No mutation command exists.
    """
    if type(timeout) is not int or not 1 <= timeout <= 60:
        raise FirewallFingerprintError("Časový limit capture musí být 1 až 60 sekund.")
    command = ["nft", "-j", "list", "ruleset"]
    try:
        result = runner(
            command, capture_output=True, text=True, check=False, timeout=timeout
        )
    except FileNotFoundError as exc:
        raise FirewallFingerprintError("Příkaz nft není dostupný.") from exc
    except subprocess.TimeoutExpired as exc:
        raise FirewallFingerprintError(
            f"Čtení nftables překročilo časový limit {timeout} s."
        ) from exc
    except OSError as exc:
        raise FirewallFingerprintError(
            f"Příkaz nft se nepodařilo bezpečně spustit: {exc}"
        ) from exc

    if not isinstance(result, subprocess.CompletedProcess):
        raise FirewallFingerprintError("Runner nftables vrátil neplatný výsledek.")
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        raise FirewallFingerprintError(
            "Čtení nftables selhalo: " + (detail[:300] or "bez podrobností")
        )
    output = result.stdout
    if not isinstance(output, str):
        raise FirewallFingerprintError("Výstup nftables není text.")
    try:
        encoded = output.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise FirewallFingerprintError("Výstup nftables není platné UTF-8.") from exc
    if not encoded or len(encoded) > MAX_RULESET_JSON_BYTES:
        raise FirewallFingerprintError("Výstup nftables je prázdný nebo překračuje limit.")
    try:
        ruleset = json.loads(
            output,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_nonfinite,
        )
    except (json.JSONDecodeError, FirewallFingerprintError) as exc:
        raise FirewallFingerprintError(
            "Příkaz nft nevrátil jednoznačný platný JSON."
        ) from exc
    if not isinstance(ruleset, dict) or not isinstance(ruleset.get("nftables"), list):
        raise FirewallFingerprintError("Výstup nftables nemá očekávanou strukturu rulesetu.")
    return ruleset


def capture_owned_table_fingerprint(
    *,
    runner: Runner = subprocess.run,
    timeout: int = DEFAULT_CAPTURE_TIMEOUT,
) -> dict[str, Any]:
    """Capture a fresh ruleset and fingerprint only the exactly owned table."""
    return fingerprint_owned_table(
        capture_nftables_ruleset(runner=runner, timeout=timeout)
    )
