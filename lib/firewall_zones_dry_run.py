"""Read-only dry-run report for multi-zone firewall policy drafts.

This module never applies nftables rules. It combines the zone renderer with
read-only host inspection and explicitly reports unknown management access.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Callable
import subprocess

from lib.firewall_zones import render_zones, validate_zones
from lib.firewall_zones_preflight import (
    FirewallZonesPreflightError,
    inspect_zone_environment,
)

Runner = Callable[..., subprocess.CompletedProcess[str]]


def _traffic_matrix(policy: dict[str, Any]) -> list[dict[str, Any]]:
    """Describe configured allow rules; absent directions are default-deny."""
    matrix = []
    for source in policy["zones"]:
        for destination in policy["zones"]:
            if source["name"] == destination["name"]:
                continue
            rules = [
                {
                    "protocol": rule["protocol"],
                    "ports": sorted(rule.get("ports", [])),
                    "description": rule.get("description", ""),
                }
                for rule in policy["rules"]
                if rule["from"] == source["name"]
                and rule["to"] == destination["name"]
            ]
            matrix.append({
                "from": source["name"],
                "to": destination["name"],
                "decision": "allow_by_explicit_rules" if rules else "default_deny",
                "rules": rules,
            })
    return matrix


def build_zone_dry_run(
    policy: dict[str, Any],
    *,
    runner: Runner = subprocess.run,
    timeout: int = 10,
) -> dict[str, Any]:
    """Build a non-applying plan; host inspection errors fail closed."""
    errors = validate_zones(policy)
    if errors:
        raise ValueError("Zónová politika není platná: " + "; ".join(errors))

    environment = inspect_zone_environment(policy, runner=runner, timeout=timeout)
    ready = bool(environment["ready"])
    management = policy.get("management_access")
    if management:
        management_warning = (
            "Management cesta je popsána v politice, ale její skutečná dosažitelnost "
            "není ověřena; pravidlo pro INPUT ani ochranný dispatcher se negeneruje."
        )
    else:
        management_warning = (
            "Vzdálená administrační cesta není v politice definována; nelze ověřit, "
            "zda budoucí změna neodřízne SSH nebo jiné administrační spojení."
        )
    warnings = [
        management_warning,
        "Existující forward/postrouting chainy mohou ovlivnit výsledné chování. "
        "Pouhý výpis rulesetu neumožňuje bezpečně vyhodnotit všechny kombinace pravidel.",
        "Zónový chain je nyní neaktivní. Tento plán nepřipojuje dispatcher a nemění "
        "aktuálně povolený ani blokovaný provoz.",
    ]
    if environment["existing_forward_chains"]:
        warnings.append(
            "Byly nalezeny existující forward hooky; jejich pravidla vyžadují "
            "ruční revizi před jakoukoli budoucí integrací."
        )
    if environment.get("existing_postrouting_chains"):
        warnings.append(
            "Byly nalezeny existující postrouting hooky; případná budoucí NAT "
            "integrace vyžaduje samostatnou revizi."
        )

    return {
        "ready_for_manual_review": ready,
        "preflight": environment,
        "proposed_nftables": render_zones(policy),
        "traffic_policy": _traffic_matrix(policy),
        "existing_objects": {
            "tables": environment.get("existing_tables", []),
            "base_chains": environment.get("existing_base_chains", []),
            "potential_interactions": {
                "forward": environment["existing_forward_chains"],
                "postrouting": environment.get("existing_postrouting_chains", []),
            },
            "objects_modified_by_this_dry_run": [],
        },
        "management_access": {
            "configured": bool(management),
            "verified": False,
            "scope": "router_input_only_documentation",
            "policy": dict(management) if management else None,
            "warning": warnings[0],
        },
        "rollback": {
            "required_now": False,
            "objects_to_restore_now": [],
            "explanation": (
                "Dry-run nic nemění, proto nyní není co vracet. Záloha ani "
                "rollback snapshot se nevytváří. Přesný budoucí rozsah rollbacku "
                "nelze určit, dokud nebude schválen konkrétní dispatcher a "
                "mechanismus aplikace."
            ),
            "future_requirements": [
                "Záloha přesných spravovaných nftables objektů před změnou.",
                "Obnova pouze objektů vlastněných router-control; nikdy flush ruleset.",
                "Časově omezený automatický rollback při ztrátě ověřeného management přístupu.",
                "Ověření výsledného rulesetu a dosažitelnosti správy před potvrzením změny.",
            ],
        },
        "warnings": warnings,
        "applied": False,
        "mutated": False,
    }


def _print_report(report: dict[str, Any]) -> None:
    print("DRY-RUN ZÓNOVÉHO FIREWALLU – NIC NEBYLO APLIKOVÁNO")
    print("Stav předletové kontroly: " + (
        "OK – lze pokračovat v ruční revizi" if report["ready_for_manual_review"]
        else "BLOKOVÁNO – prostředí není připravené"
    ))
    for error in report["preflight"]["errors"]:
        print(f"CHYBA: {error}")

    print("\nNavržený nftables chain (neaktivní, bez hooku):")
    print(report["proposed_nftables"], end="")
    print("Politika provozu mezi zónami:")
    for item in report["traffic_policy"]:
        if item["decision"] == "default_deny":
            detail = "výchozí zákaz"
        else:
            detail = "; ".join(
                f'{rule["protocol"]}'
                + (f' porty {",".join(map(str, rule["ports"]))}' if rule["ports"] else "")
                for rule in item["rules"]
            )
        print(f'- {item["from"]} → {item["to"]}: {detail}')

    print("\nExistující nftables objekty:")
    for table in report["existing_objects"]["tables"]:
        print(f'- tabulka {table["family"]} {table["name"]}')
    for chain in report["existing_objects"]["base_chains"]:
        print(
            f'- hook {chain["hook"]}: {chain["family"]} '
            f'{chain["table"]}/{chain["name"]} priority={chain["priority"]} '
            f'policy={chain["policy"]}'
        )
    print("Objekty změněné tímto dry-runem: žádné.")
    management = report["management_access"]
    if management["configured"]:
        details = management["policy"]
        print(
            "\nSpráva routeru: ZADÁNO, ALE NEOVĚŘENO – "
            f'{details["interface"]}, {details["source_network"]}, '
            f'{details["protocol"]}/{details["port"]}.'
        )
    else:
        print("\nSpráva routeru: NEOVĚŘENO – management rozhraní/cesta nejsou zadány.")
    print("Rollback: nyní není potřeba; žádná změna ani záloha nebyla provedena.")
    print("\nUpozornění:")
    for warning in report["warnings"]:
        print(f"- {warning}")
    print("\nVýsledek: applied=false, mutated=false")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("policy", help="JSON soubor zónové politiky")
    parser.add_argument("--json", action="store_true", help="vypíše celý report jako JSON")
    args = parser.parse_args()
    path = Path(args.policy)
    try:
        if path.is_symlink() or not path.is_file():
            raise ValueError("Soubor politiky neexistuje, není běžným souborem nebo je symlink.")
        with path.open(encoding="utf-8") as handle:
            policy = json.load(handle)
        report = build_zone_dry_run(policy)
    except (OSError, json.JSONDecodeError, ValueError, FirewallZonesPreflightError) as exc:
        print(f"CHYBA: dry-run nelze bezpečně sestavit: {exc}")
        return 1

    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        _print_report(report)
    return 0 if report["ready_for_manual_review"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
