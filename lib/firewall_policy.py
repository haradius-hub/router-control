"""Validated firewall-zone policy and nftables draft generation.

This module is deliberately non-applying: it only validates data and renders
an nftables configuration draft. It never invokes nft or changes live rules.
"""
from __future__ import annotations
import argparse, ipaddress, json, os, re, tempfile
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
IFACE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,15}$")

def validate_policy(policy: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    if not isinstance(policy, dict) or policy.get("schema_version") != SCHEMA_VERSION:
        return ["Neznámá nebo neplatná verze firewall politiky."]
    wan, lan, options = policy.get("wan"), policy.get("lan"), policy.get("policy")
    if not all(isinstance(item, dict) for item in (wan, lan, options)):
        return ["Politika musí obsahovat objekty wan, lan a policy."]
    wan_iface, lan_iface = wan.get("interface"), lan.get("interface")
    for label, value in (("WAN", wan_iface), ("LAN", lan_iface)):
        if not isinstance(value, str) or not IFACE_RE.fullmatch(value):
            errors.append(f"{label}: neplatný název rozhraní.")
    if isinstance(wan_iface, str) and wan_iface == lan_iface:
        errors.append("WAN a LAN nesmí používat stejné rozhraní.")
    lan4 = None
    try:
        lan4 = ipaddress.IPv4Network(lan.get("ipv4_network"), strict=True)
        if lan4.is_loopback or lan4.is_link_local or lan4.is_multicast or lan4.is_unspecified:
            raise ValueError()
    except (ValueError, TypeError):
        errors.append("LAN IPv4 síť musí být platná IPv4 síť v CIDR zápisu (např. 192.168.50.0/24).")
    lan6_value = lan.get("ipv6_prefix", "")
    if lan6_value:
        try:
            lan6 = ipaddress.IPv6Network(lan6_value, strict=True)
            if lan6.prefixlen != 64 or lan6.is_multicast or lan6.is_link_local or lan6.is_unspecified or lan6.is_loopback:
                raise ValueError()
        except (ValueError, TypeError):
            errors.append("LAN IPv6 prefix musí být platná IPv6 síť /64, nebo prázdný.")
    for key in ("allow_lan_to_wan", "masquerade_ipv4"):
        if not isinstance(options.get(key), bool):
            errors.append(f"Volba {key} musí být true nebo false.")
    if options.get("masquerade_ipv4") is True and options.get("allow_lan_to_wan") is not True:
        errors.append("IPv4 masquerading nelze zapnout, pokud je zakázán provoz LAN → WAN.")
    if options.get("masquerade_ipv4") is True and lan4 is None:
        errors.append("IPv4 masquerading vyžaduje platnou LAN IPv4 síť.")
    return errors

def build_policy(*, wan_interface: str, lan_interface: str, lan_ipv4_network: str,
                 lan_ipv6_prefix: str = "", allow_lan_to_wan: bool = True,
                 masquerade_ipv4: bool = True) -> dict[str, Any]:
    return {"schema_version": SCHEMA_VERSION, "status": "draft",
            "wan": {"interface": wan_interface},
            "lan": {"interface": lan_interface, "ipv4_network": lan_ipv4_network,
                    "ipv6_prefix": lan_ipv6_prefix},
            "policy": {"allow_lan_to_wan": allow_lan_to_wan,
                       "masquerade_ipv4": masquerade_ipv4}}

def render_nftables(policy: dict[str, Any]) -> str:
    errors = validate_policy(policy)
    if errors: raise ValueError("\n".join(errors))
    wan, lan = policy["wan"]["interface"], policy["lan"]["interface"]
    lan4 = ipaddress.IPv4Network(policy["lan"]["ipv4_network"], strict=True)
    lan6_value, options = policy["lan"].get("ipv6_prefix", ""), policy["policy"]
    lines = ["# router-control firewall draft",
      "# GENERATED FILE: NOT APPLIED. Review interfaces and policy before deployment.",
      "# This fragment owns only router_control_filter and router_control_nat tables.",
      "table inet router_control_filter {",
      "    chain input {", "        type filter hook input priority filter; policy drop;",
      '        iifname "lo" accept', "        ct state established,related accept",
      "        ct state invalid drop", "        meta l4proto { icmp, ipv6-icmp } accept",
      "    }", "    chain forward {", "        type filter hook forward priority filter; policy drop;",
      "        ct state established,related accept", "        ct state invalid drop"]
    if options["allow_lan_to_wan"]:
        lines.append(f'        iifname "{lan}" oifname "{wan}" ip saddr {lan4} accept')
        if lan6_value:
            lines.append(f'        iifname "{lan}" oifname "{wan}" ip6 saddr {ipaddress.IPv6Network(lan6_value, strict=True)} accept')
    lines += ["    }", "    chain output {", "        type filter hook output priority filter; policy accept;",
              "    }", "}"]
    if options["masquerade_ipv4"]:
        lines += ["", "table ip router_control_nat {", "    chain postrouting {",
          "        type nat hook postrouting priority srcnat; policy accept;",
          f'        oifname "{wan}" ip saddr {lan4} masquerade', "    }", "}"]
    return "\n".join(lines) + "\n"

def save_policy(path: str | Path, policy: dict[str, Any]) -> None:
    errors = validate_policy(policy)
    if errors: raise ValueError("\n".join(errors))
    target = Path(path)
    if target.is_symlink(): raise ValueError("Cílový soubor nesmí být symlink.")
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(target.parent, 0o700)
    fd, temporary = tempfile.mkstemp(prefix=".firewall-policy.", dir=target.parent, text=True)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(policy, stream, ensure_ascii=False, indent=2); stream.write("\n")
            stream.flush(); os.fsync(stream.fileno())
        os.chmod(temporary, 0o600); os.replace(temporary, target); os.chmod(target, 0o600)
    finally:
        if os.path.exists(temporary): os.unlink(temporary)

def load_policy(path: str | Path) -> dict[str, Any]:
    target = Path(path)
    if target.is_symlink() or not target.is_file():
        raise ValueError("Soubor politiky neexistuje nebo není běžným souborem.")
    if target.stat().st_mode & 0o077: raise ValueError("Soubor politiky musí mít práva 600.")
    with target.open(encoding="utf-8") as stream: policy = json.load(stream)
    errors = validate_policy(policy)
    if errors: raise ValueError("\n".join(errors))
    return policy

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    create = sub.add_parser("create", help="vytvoří datový návrh firewall politiky")
    create.add_argument("path"); create.add_argument("--wan-interface", required=True)
    create.add_argument("--lan-interface", required=True); create.add_argument("--lan-ipv4-network", required=True)
    create.add_argument("--lan-ipv6-prefix", default="")
    create.add_argument("--no-lan-to-wan", action="store_true")
    create.add_argument("--no-masquerade-ipv4", action="store_true")
    render = sub.add_parser("render", help="vygeneruje nftables fragment do stdout")
    render.add_argument("path")
    args = parser.parse_args()
    try:
        if args.command == "create":
            policy = build_policy(wan_interface=args.wan_interface, lan_interface=args.lan_interface,
              lan_ipv4_network=args.lan_ipv4_network, lan_ipv6_prefix=args.lan_ipv6_prefix,
              allow_lan_to_wan=not args.no_lan_to_wan, masquerade_ipv4=not args.no_masquerade_ipv4)
            save_policy(args.path, policy)
            print("Firewall politika byla ověřena a uložena jako návrh. Aktivní firewall nebyl změněn.")
        else: print(render_nftables(load_policy(args.path)), end="")
        return 0
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"CHYBA: {exc}"); return 1

if __name__ == "__main__": raise SystemExit(main())
