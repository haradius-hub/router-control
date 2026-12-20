"""Validated, non-applying dual-stack router configuration plans.

A plan is data only. This module never touches Linux interfaces, routes,
network manager files, dnsmasq, Router Advertisements, or firewall rules.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any

try:
    from .ip_validation import parse_interface, parse_network, validate_gateway
except ImportError:  # Direct execution: python3 lib/network_config.py
    from ip_validation import parse_interface, parse_network, validate_gateway

SCHEMA_VERSION = 1
IFACE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,15}$")


def _require_iface(value: str, label: str) -> str:
    if not isinstance(value, str) or not IFACE_RE.fullmatch(value):
        raise ValueError(f"{label}: neplatný název rozhraní")
    return value


def _require_mac(value: str, label: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}", value):
        raise ValueError(f"{label}: neplatná MAC adresa")
    return value.lower()


def validate_plan(plan: dict[str, Any]) -> list[str]:
    """Return validation errors; an empty list means the plan is internally valid."""
    errors: list[str] = []
    if not isinstance(plan, dict) or plan.get("schema_version") != SCHEMA_VERSION:
        return ["Neznámá nebo neplatná verze datového modelu."]
    wan = plan.get("wan")
    lan = plan.get("lan")
    if not isinstance(wan, dict) or not isinstance(lan, dict):
        return ["Plán musí obsahovat objekty wan a lan."]

    try:
        wan_iface = _require_iface(wan.get("interface"), "WAN")
    except ValueError as exc:
        errors.append(str(exc))
        wan_iface = ""

    lan_ifaces = lan.get("interfaces")
    if not isinstance(lan_ifaces, list) or not lan_ifaces:
        errors.append("LAN musí obsahovat alespoň jedno rozhraní.")
        lan_ifaces = []
    normalized_lans: list[str] = []
    for item in lan_ifaces:
        try:
            name = _require_iface(item, "LAN")
            if name in normalized_lans:
                errors.append(f"LAN rozhraní {name} je uvedeno vícekrát.")
            normalized_lans.append(name)
        except ValueError as exc:
            errors.append(str(exc))
    if wan_iface and wan_iface in normalized_lans:
        errors.append("Stejné rozhraní nemůže být současně WAN a LAN.")
    try:
        _require_mac(wan.get("mac"), "WAN")
    except ValueError as exc:
        errors.append(str(exc))
    lan_macs = lan.get("macs")
    if not isinstance(lan_macs, list) or len(lan_macs) != len(normalized_lans):
        errors.append("Počet LAN MAC adres musí odpovídat počtu LAN rozhraní.")
    else:
        normalized_macs = []
        for mac in lan_macs:
            try:
                normalized_macs.append(_require_mac(mac, "LAN"))
            except ValueError as exc:
                errors.append(str(exc))
        if len(set(normalized_macs)) != len(normalized_macs):
            errors.append("LAN obsahuje duplicitní MAC adresy.")

    wan_v4_mode = wan.get("ipv4_mode")
    if wan_v4_mode not in {"dhcp", "static", "pppoe", "disabled"}:
        errors.append("WAN IPv4 režim musí být dhcp, static, pppoe nebo disabled.")
    vlan_id = wan.get("vlan_id")
    if vlan_id is not None and (isinstance(vlan_id, bool) or not isinstance(vlan_id, int) or not 1 <= vlan_id <= 4094):
        errors.append("WAN VLAN ID musí být celé číslo v rozsahu 1 až 4094, nebo null.")

    wan_v4 = None
    if wan_v4_mode == "static":
        try:
            wan_v4 = parse_interface(wan.get("ipv4_address", ""), 4)
            if wan.get("ipv4_gateway"):
                validate_gateway(wan["ipv4_gateway"], str(wan_v4))
        except (ValueError, TypeError) as exc:
            errors.append(f"WAN IPv4: {exc}")
    elif wan.get("ipv4_address") or wan.get("ipv4_gateway"):
        errors.append("WAN IPv4 adresa/brána musí být prázdná, pokud režim není static.")
    if wan_v4_mode == "pppoe" and wan.get("ipv6_mode") == "static":
        errors.append("U PPPoE zatím nelze zadat statickou IPv6 adresu na fyzickém WAN.")

    wan_v6_mode = wan.get("ipv6_mode")
    if wan_v6_mode not in {"auto", "dhcpv6", "static", "disabled"}:
        errors.append("WAN IPv6 režim musí být auto, dhcpv6, static nebo disabled.")
    wan_v6 = None
    if wan_v6_mode == "static":
        try:
            wan_v6 = parse_interface(wan.get("ipv6_address", ""), 6)
            if wan.get("ipv6_gateway"):
                validate_gateway(wan["ipv6_gateway"], str(wan_v6))
        except (ValueError, TypeError) as exc:
            errors.append(f"WAN IPv6: {exc}")
    elif wan.get("ipv6_address") or wan.get("ipv6_gateway"):
        errors.append("WAN IPv6 adresa/brána musí být prázdná, pokud režim není static.")

    lan_v4 = None
    try:
        lan_v4 = parse_interface(lan.get("ipv4_address", ""), 4)
        if lan_v4.ip in (lan_v4.network.network_address, lan_v4.network.broadcast_address):
            raise ValueError("adresa routeru nesmí být adresa sítě ani broadcast")
    except (ValueError, TypeError) as exc:
        errors.append(f"LAN IPv4: {exc}")

    dhcp_start = dhcp_end = None
    try:
        dhcp_start = ipaddress.IPv4Address(lan.get("dhcp4_start", ""))
        dhcp_end = ipaddress.IPv4Address(lan.get("dhcp4_end", ""))
        if lan_v4:
            for address in (dhcp_start, dhcp_end):
                if address not in lan_v4.network or address in (
                    lan_v4.network.network_address, lan_v4.network.broadcast_address, lan_v4.ip
                ):
                    raise ValueError("DHCP rozsah musí být uvnitř LAN podsítě a nesmí obsahovat adresu routeru")
            if int(dhcp_start) > int(dhcp_end):
                raise ValueError("začátek DHCP rozsahu je za jeho koncem")
    except (ValueError, TypeError) as exc:
        errors.append(f"DHCPv4: {exc}")

    lan_v6 = None
    lan_v6_mode = lan.get("ipv6_mode")
    if lan_v6_mode not in {"slaac", "dhcpv6", "off"}:
        errors.append("LAN IPv6 režim musí být slaac, dhcpv6 nebo off.")
    if lan_v6_mode in {"slaac", "dhcpv6"}:
        try:
            lan_v6 = parse_network(lan.get("ipv6_prefix", ""), 6)
            if lan_v6.prefixlen != 64:
                raise ValueError("pro tento návrh LAN se SLAAC/DHCPv6 je vyžadován prefix /64")
            if (lan_v6.network_address.is_multicast or lan_v6.network_address.is_link_local
                    or lan_v6.network_address.is_unspecified or lan_v6.network_address.is_loopback):
                raise ValueError("LAN prefix nesmí být multicast, link-local, unspecified ani loopback")
        except (ValueError, TypeError) as exc:
            errors.append(f"LAN IPv6: {exc}")
    elif lan.get("ipv6_prefix"):
        errors.append("LAN IPv6 prefix musí být prázdný, pokud je IPv6 vypnuto.")

    if wan_v4 and lan_v4 and wan_v4.network.overlaps(lan_v4.network):
        errors.append("WAN a LAN IPv4 podsítě se překrývají.")
    if wan_v6 and lan_v6 and wan_v6.network.overlaps(lan_v6):
        errors.append("WAN a LAN IPv6 prefixy se překrývají.")

    return errors


def build_plan(*, wan_interface: str, wan_mac: str, wan_ipv4_mode: str, wan_ipv4_address: str,
               wan_ipv4_gateway: str, wan_ipv6_mode: str, wan_ipv6_address: str,
               wan_ipv6_gateway: str, lan_interfaces: list[str], lan_macs: list[str], lan_ipv4_address: str,
               dhcp4_start: str, dhcp4_end: str, lan_ipv6_mode: str,
               lan_ipv6_prefix: str, wan_vlan_id: int | None = None) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "status": "draft",
        "wan": {
            "interface": wan_interface, "mac": wan_mac, "ipv4_mode": wan_ipv4_mode,
            "vlan_id": wan_vlan_id,
            "ipv4_address": wan_ipv4_address, "ipv4_gateway": wan_ipv4_gateway,
            "ipv6_mode": wan_ipv6_mode, "ipv6_address": wan_ipv6_address,
            "ipv6_gateway": wan_ipv6_gateway,
        },
        "lan": {
            "interfaces": lan_interfaces, "macs": lan_macs, "ipv4_address": lan_ipv4_address,
            "dhcp4_start": dhcp4_start, "dhcp4_end": dhcp4_end,
            "ipv6_mode": lan_ipv6_mode, "ipv6_prefix": lan_ipv6_prefix,
        },
    }


def save_plan(path: str | Path, plan: dict[str, Any]) -> None:
    errors = validate_plan(plan)
    if errors:
        raise ValueError("\n".join(errors))
    target = Path(path)
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(target.parent, 0o700)
    fd, temporary = tempfile.mkstemp(prefix=".ip-plan.", dir=target.parent, text=True)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(plan, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, target)
        os.chmod(target, 0o600)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def load_plan(path: str | Path) -> dict[str, Any]:
    target = Path(path)
    if target.is_symlink() or not target.is_file():
        raise ValueError("Soubor návrhu neexistuje nebo není běžným souborem.")
    if target.stat().st_mode & 0o077:
        raise ValueError("Soubor návrhu musí mít přístupová práva 600 (bez přístupu skupiny/ostatních).")
    with target.open(encoding="utf-8") as stream:
        plan = json.load(stream)
    errors = validate_plan(plan)
    if errors:
        raise ValueError("\n".join(errors))
    return plan


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("validate", help="ověří uložený návrh bez jeho aplikace")
    check.add_argument("path")
    create = sub.add_parser("create", help="ověří a bezpečně uloží nový návrh")
    create.add_argument("path")
    create.add_argument("--wan-interface", required=True)
    create.add_argument("--wan-mac", required=True)
    create.add_argument("--wan-ipv4-mode", required=True, choices=("dhcp", "static", "pppoe", "disabled"))
    create.add_argument("--wan-vlan-id", type=int, default=None, help="volitelné WAN VLAN ID (1–4094)")
    create.add_argument("--wan-ipv4-address", default="")
    create.add_argument("--wan-ipv4-gateway", default="")
    create.add_argument("--wan-ipv6-mode", required=True)
    create.add_argument("--wan-ipv6-address", default="")
    create.add_argument("--wan-ipv6-gateway", default="")
    create.add_argument("--lan-interfaces", required=True, help="názvy oddělené čárkou")
    create.add_argument("--lan-macs", required=True, help="MAC adresy oddělené čárkou ve stejném pořadí")
    create.add_argument("--lan-ipv4-address", required=True)
    create.add_argument("--dhcp4-start", required=True)
    create.add_argument("--dhcp4-end", required=True)
    create.add_argument("--lan-ipv6-mode", required=True)
    create.add_argument("--lan-ipv6-prefix", default="")
    args = parser.parse_args()
    try:
        if args.command == "create":
            plan = build_plan(
                wan_interface=args.wan_interface,
                wan_mac=args.wan_mac,
                wan_ipv4_mode=args.wan_ipv4_mode,
                wan_vlan_id=args.wan_vlan_id,
                wan_ipv4_address=args.wan_ipv4_address,
                wan_ipv4_gateway=args.wan_ipv4_gateway,
                wan_ipv6_mode=args.wan_ipv6_mode,
                wan_ipv6_address=args.wan_ipv6_address,
                wan_ipv6_gateway=args.wan_ipv6_gateway,
                lan_interfaces=[item for item in args.lan_interfaces.split(",") if item],
                lan_macs=[item for item in args.lan_macs.split(",") if item],
                lan_ipv4_address=args.lan_ipv4_address,
                dhcp4_start=args.dhcp4_start,
                dhcp4_end=args.dhcp4_end,
                lan_ipv6_mode=args.lan_ipv6_mode,
                lan_ipv6_prefix=args.lan_ipv6_prefix,
            )
            save_plan(args.path, plan)
            print("Návrh byl ověřen a bezpečně uložen. Síť nebyla změněna.")
        else:
            plan = load_plan(args.path)
            print("Návrh je syntakticky a logicky platný (nebyl aplikován).")
            print(f"WAN: {plan['wan']['interface']} | LAN: {', '.join(plan['lan']['interfaces'])}")
        return 0
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"Chyba návrhu: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
