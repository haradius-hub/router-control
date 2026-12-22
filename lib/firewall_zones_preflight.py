""""Read-only preflight for multi-zone firewall drafts; never changes the host."""
from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path
from typing import Callable, Any

from lib.firewall_zones import validate_zones
from lib.firewall_zones_ownership import (
    OwnershipInspectionError,
    inspect_ruleset_ownership,
)


class FirewallZonesPreflightError(RuntimeError):
    """The host state cannot be safely inspected."""


Runner = Callable[..., subprocess.CompletedProcess[str]]


def _run_json(args: list[str], *, runner: Runner, timeout: int) -> Any:
    try:
        result = runner(
            args, capture_output=True, text=True, check=False, timeout=timeout
        )
    except FileNotFoundError as exc:
        raise FirewallZonesPreflightError(
            f"Chybí potřebný příkaz: {args[0]}."
        ) from exc
    except subprocess.TimeoutExpired as exc:
        raise FirewallZonesPreflightError(
            f"Příkaz {args[0]} překročil časový limit {timeout} s."
        ) from exc
    except OSError as exc:
        raise FirewallZonesPreflightError(
            f"Příkaz {args[0]} se nepodařilo spustit: {exc}"
        ) from exc

    detail = (result.stderr or result.stdout or "").strip()
    if result.returncode != 0:
        raise FirewallZonesPreflightError(
            f"Příkaz {args[0]} skončil chybou: {detail[:400] or 'bez podrobností'}"
        )
    try:
        return json.loads(result.stdout)
    except (TypeError, json.JSONDecodeError) as exc:
        raise FirewallZonesPreflightError(
            f"Příkaz {args[0]} nevrátil platný JSON."
        ) from exc


def inspect_zone_environment(
    policy: dict[str, Any],
    *,
    runner: Runner = subprocess.run,
    timeout: int = 10,
) -> dict[str, Any]:
    """Inspect interfaces, tables and every chain object using fixed read-only commands."""
    errors = validate_zones(policy)
    if errors:
        raise FirewallZonesPreflightError(
            "Zónová politika není platná: " + "; ".join(errors)
        )

    links = _run_json(["ip", "-j", "link", "show"], runner=runner, timeout=timeout)
    if not isinstance(links, list):
        raise FirewallZonesPreflightError("Výstup ip link nemá očekávaný JSON seznam.")
    available = {
        item.get("ifname")
        for item in links
        if isinstance(item, dict) and isinstance(item.get("ifname"), str)
    }
    required = {zone["interface"] for zone in policy["zones"]}
    management = policy.get("management_access")
    if isinstance(management, dict) and isinstance(management.get("interface"), str):
        required.add(management["interface"])
    missing = sorted(required - available)

    ruleset = _run_json(
        ["nft", "-j", "list", "ruleset"], runner=runner, timeout=timeout
    )
    if not isinstance(ruleset, dict) or not isinstance(ruleset.get("nftables"), list):
        raise FirewallZonesPreflightError(
            "Výstup nftables nemá očekávanou strukturu JSON."
        )

    try:
        ownership = inspect_ruleset_ownership(ruleset)
    except OwnershipInspectionError as exc:
        raise FirewallZonesPreflightError(
            f"Vlastnictví cílové nftables tabulky nelze bezpečně určit: {exc}"
        ) from exc
    table_collision = ownership["status"] != "absent"
    tables = []
    table_keys = set()
    base_chains = []
    forward_chains = []
    postrouting_chains = []

    for entry in ruleset["nftables"]:
        if not isinstance(entry, dict):
            raise FirewallZonesPreflightError(
                "Neplatná položka v seznamu nftables; kontrola se zastavila."
            )

        if "table" in entry:
            table = entry["table"]
            if not isinstance(table, dict):
                raise FirewallZonesPreflightError(
                    "Objekt table v nftables JSON není slovník."
                )
            family, name = table.get("family"), table.get("name")
            if not isinstance(family, str) or not family or not isinstance(name, str) or not name:
                raise FirewallZonesPreflightError(
                    "Objekt table nemá úplnou identitu."
                )
            key = (family, name)
            if key not in table_keys:
                tables.append({"family": family, "name": name})
                table_keys.add(key)

        if "chain" not in entry:
            continue
        chain = entry["chain"]
        if not isinstance(chain, dict):
            raise FirewallZonesPreflightError(
                "Objekt chain v nftables JSON není slovník."
            )

        family, table_name, chain_name = (
            chain.get("family"), chain.get("table"), chain.get("name")
        )
        if not all(
            isinstance(value, str) and value
            for value in (family, table_name, chain_name)
        ):
            raise FirewallZonesPreflightError(
                "Chain nemá úplnou identitu (family/table/name); "
                "kompatibilitu firewallu nelze bezpečně určit."
            )

        # A regular chain has no hook. Validate its identity, then leave it
        # out of the base-chain compatibility inventory.
        if "hook" not in chain:
            continue

        hook, priority, policy_value = (
            chain.get("hook"), chain.get("prio"), chain.get("policy")
        )
        if (
            not isinstance(hook, str) or not hook
            or type(priority) is not int
            or (policy_value is not None and policy_value not in ("accept", "drop"))
        ):
            raise FirewallZonesPreflightError(
                "Neúplný nebo nepodporovaný záznam base chainu; "
                "kompatibilitu firewallu nelze bezpečně určit."
            )
        item = {
            "family": family,
            "table": table_name,
            "name": chain_name,
            "hook": hook,
            "priority": priority,
            "policy": policy_value,
        }
        base_chains.append(item)
        if hook == "forward":
            forward_chains.append(item)
        elif hook == "postrouting":
            postrouting_chains.append(item)

    if missing:
        errors.append("Chybí síťová rozhraní: " + ", ".join(missing))
    if table_collision:
        errors.append(
            "Cílová tabulka inet router_control_zones již existuje "
            f"(stav vlastnictví: {ownership['status']}); převzetí ani aplikace nejsou povoleny."
        )
    if forward_chains:
        errors.append(
            "Byly nalezeny existující forward base chainy; jejich vzájemné "
            "působení není v této fázi automaticky podporováno. Aplikace je zablokována."
        )

    return {
        "ready": not errors,
        "errors": errors,
        "required_interfaces": sorted(required),
        "missing_interfaces": missing,
        "table_collision": table_collision,
        "table_ownership": ownership,
        "existing_tables": tables,
        "existing_base_chains": base_chains,
        "existing_forward_chains": forward_chains,
        "existing_postrouting_chains": postrouting_chains,
        "applied": False,
        "mutated": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("policy", help="JSON soubor zónové politiky")
    args = parser.parse_args()
    path = Path(args.policy)
    try:
        if path.is_symlink() or not path.is_file():
            raise FirewallZonesPreflightError(
                "Soubor politiky neexistuje, není běžným souborem nebo je symlink."
            )
        with path.open(encoding="utf-8") as handle:
            policy = json.load(handle)
        result = inspect_zone_environment(policy)
    except (OSError, json.JSONDecodeError, FirewallZonesPreflightError) as exc:
        print(f"CHYBA: {exc}")
        return 1

    if result["ready"]:
        print("OK: rozhraní existují a cílová tabulka nekoliduje.")
    else:
        print("CHYBA: předběžná kontrola zónového firewallu neprošla.")
        for error in result["errors"]:
            print(f"- {error}")
    for label, key in (
        ("forward", "existing_forward_chains"),
        ("postrouting", "existing_postrouting_chains"),
    ):
        if result[key]:
            print(f"INFO: nalezené {label} chainy vyžadují ruční revizi:")
            for chain in result[key]:
                print(
                    f"- {chain['family']} {chain['table']}/{chain['name']} "
                    f"priority={chain['priority']} policy={chain['policy']}"
                )
    print("Kontrola byla pouze čtecí; firewall nebyl změněn.")
    return 0 if result["ready"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
