"""Read-only preflight for multi-zone firewall drafts; never changes the host."""
from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path
from typing import Callable, Any

from lib.firewall_zones import validate_zones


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
    """Inspect interfaces and nftables names using fixed read-only commands."""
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
    missing = sorted(required - available)

    ruleset = _run_json(
        ["nft", "-j", "list", "ruleset"], runner=runner, timeout=timeout
    )
    if not isinstance(ruleset, dict) or not isinstance(ruleset.get("nftables"), list):
        raise FirewallZonesPreflightError(
            "Výstup nftables nemá očekávanou strukturu JSON."
        )

    table_collision = False
    forward_chains = []
    for entry in ruleset["nftables"]:
        if not isinstance(entry, dict):
            continue
        table = entry.get("table")
        if (
            isinstance(table, dict)
            and table.get("family") == "inet"
            and table.get("name") == "router_control_zones"
        ):
            table_collision = True
        chain = entry.get("chain")
        if isinstance(chain, dict) and chain.get("hook") == "forward":
            forward_chains.append({
                "family": chain.get("family"),
                "table": chain.get("table"),
                "name": chain.get("name"),
                "priority": chain.get("prio"),
                "policy": chain.get("policy"),
            })

    if missing:
        errors.append("Chybí síťová rozhraní: " + ", ".join(missing))
    if table_collision:
        errors.append(
            "Tabulka inet router_control_zones již existuje; automatické převzetí není povoleno."
        )

    return {
        "ready": not errors,
        "errors": errors,
        "required_interfaces": sorted(required),
        "missing_interfaces": missing,
        "table_collision": table_collision,
        "existing_forward_chains": forward_chains,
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
    if result["existing_forward_chains"]:
        print("INFO: nalezené existující forward chainy vyžadují ruční revizi:")
        for chain in result["existing_forward_chains"]:
            print(
                f"- {chain['family']} {chain['table']}/{chain['name']} "
                f"priority={chain['priority']} policy={chain['policy']}"
            )
    print("Kontrola byla pouze čtecí; firewall nebyl změněn.")
    return 0 if result["ready"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
