#!/usr/bin/env python3
"""Read-only preflight for a future LAN bridge; never changes network state."""
from __future__ import annotations

import argparse
import json
import re
import subprocess
from pathlib import Path
from typing import Any, Callable

try:
    from .network_config import load_plan
except ImportError:
    from network_config import load_plan


class NetworkPreflightError(RuntimeError):
    """The LAN bridge preflight could not safely complete."""


Runner = Callable[..., subprocess.CompletedProcess[str]]
BRIDGE_NAME = "rc-lan0"


def _json_command(command: list[str], runner: Runner) -> Any:
    try:
        result = runner(command, capture_output=True, text=True, check=False, timeout=10)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise NetworkPreflightError(f"Příkaz ip se nepodařilo bezpečně dokončit: {exc}") from exc
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "bez podrobností").strip()
        raise NetworkPreflightError(f"Příkaz ip selhal: {detail[:250]}")
    try:
        return json.loads(result.stdout)
    except (TypeError, json.JSONDecodeError) as exc:
        raise NetworkPreflightError("Příkaz ip vrátil neplatná JSON data.") from exc


def inspect_lan_bridge_readiness(
    plan_path: str | Path,
    *,
    sysfs_root: str | Path = "/sys/class/net",
    runner: Runner = subprocess.run,
) -> dict[str, Any]:
    """Inspect selected LAN ports and a reserved bridge name without mutation."""
    try:
        plan = load_plan(plan_path)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        raise NetworkPreflightError(f"Uložený IP plán nelze ověřit: {exc}") from exc

    root = Path(sysfs_root)
    links = _json_command(["ip", "-j", "-d", "link", "show"], runner)
    if not isinstance(links, list) or any(not isinstance(item, dict) for item in links):
        raise NetworkPreflightError("Příkaz ip vrátil neočekávaný seznam rozhraní.")
    by_name = {item.get("ifname"): item for item in links if isinstance(item.get("ifname"), str)}
    errors: list[str] = []
    warnings: list[str] = []
    report: list[str] = []

    if BRIDGE_NAME in by_name:
        errors.append(f"Název budoucího bridge {BRIDGE_NAME} již používá existující rozhraní; router-control jej nepřevezme.")

    wan = plan["wan"]
    ifaces = plan["lan"]["interfaces"]
    macs = plan["lan"]["macs"]
    if not isinstance(ifaces, list) or not isinstance(macs, list) or len(ifaces) != len(macs):
        raise NetworkPreflightError("Seznam LAN rozhraní a MAC adres v IP plánu není konzistentní.")

    for iface, expected_mac in zip(ifaces, macs):
        if not isinstance(iface, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", iface):
            errors.append("IP plán obsahuje neplatný název LAN rozhraní.")
            continue
        if iface == wan["interface"]:
            errors.append(f"Rozhraní {iface} je současně WAN a LAN.")
            continue
        info = by_name.get(iface)
        physical = root / iface
        if info is None or not physical.is_dir() or not (physical / "device").exists():
            errors.append(f"LAN port {iface} neexistuje nebo již není fyzickou kartou.")
            continue
        try:
            current_mac = (physical / "address").read_text(encoding="ascii").strip().lower()
        except OSError:
            errors.append(f"MAC adresu LAN portu {iface} nelze přečíst.")
            continue
        if current_mac != str(expected_mac).lower():
            errors.append(f"MAC adresa LAN portu {iface} neodpovídá uloženému IP plánu.")
            continue

        master = info.get("master")
        if isinstance(master, str) and master:
            errors.append(f"LAN port {iface} je již připojen k nadřazenému rozhraní {master}; automatické převzetí není povoleno.")
        linkinfo = info.get("linkinfo")
        if isinstance(linkinfo, dict) and linkinfo.get("info_kind") in {"bridge", "bond", "vlan", "vrf", "veth"}:
            errors.append(f"LAN port {iface} již není samostatným fyzickým portem (typ {linkinfo.get('info_kind')}).")

        addresses = _json_command(["ip", "-j", "address", "show", "dev", iface], runner)
        if not isinstance(addresses, list) or len(addresses) != 1 or not isinstance(addresses[0], dict):
            raise NetworkPreflightError(f"Nelze bezpečně přečíst adresy rozhraní {iface}.")
        addr_info = addresses[0].get("addr_info", [])
        if not isinstance(addr_info, list):
            raise NetworkPreflightError(f"Příkaz ip vrátil neplatný seznam adres pro {iface}.")
        assigned = [
            f"{item.get('local')}/{item.get('prefixlen')}"
            for item in addr_info if isinstance(item, dict) and item.get("local")
        ]
        if assigned:
            warnings.append(f"LAN port {iface} má nyní přiřazené adresy ({', '.join(assigned)}); před budoucím bridge bude nutné bezpečně vyřešit jejich přesun.")
        flags = info.get("flags", [])
        if isinstance(flags, list) and "UP" in flags:
            warnings.append(f"LAN port {iface} je již UP; před aplikací bude nutné ověřit, zda jej nepoužívá aktivní síť.")
        report.append(f"LAN {iface} ({current_mac}): identita fyzického portu OK.")

    return {
        "ready": not errors,
        "errors": errors,
        "warnings": warnings,
        "report": report,
        "bridge_name": BRIDGE_NAME,
        "applied": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plan", help="cesta k uloženému ip-plan.json")
    args = parser.parse_args()
    try:
        result = inspect_lan_bridge_readiness(args.plan)
    except NetworkPreflightError as exc:
        print(f"CHYBA: {exc}")
        return 2
    print(f"Budoucí LAN bridge: {result['bridge_name']}")
    for line in result["report"]:
        print(f"OK: {line}")
    for line in result["warnings"]:
        print(f"VAROVÁNÍ: {line}")
    for line in result["errors"]:
        print(f"BLOKACE: {line}")
    if result["ready"]:
        print("Předběžná kontrola LAN portů prošla. Bridge nebyl vytvořen a síť nebyla změněna.")
        return 0
    print("Předběžná kontrola neprošla. Bridge nebyl vytvořen a síť nebyla změněna.")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
