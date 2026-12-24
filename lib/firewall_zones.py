"""Validated multi-zone firewall policy drafts (no live application)."""
from __future__ import annotations
import argparse, ipaddress, json, re
from typing import Any

from lib.firewall_zones_ownership import OWNER_MARKER

NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
IFACE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,15}$")
PROTOCOLS = {"tcp", "udp"}
def validate_zones(data: dict[str, Any]) -> list[str]:
    errors=[]
    if not isinstance(data,dict) or data.get("schema_version") != 1:
        return ["Neplatná verze zónové politiky."]
    zones=data.get("zones"); rules=data.get("rules")
    if not isinstance(zones,list) or not 2 <= len(zones) <= 32:
        return ["Politika musí obsahovat 2 až 32 zón."]
    if not isinstance(rules,list) or len(rules)>256:
        return ["Pravidla musí být seznam nejvýše 256 položek."]
    names=set(); interfaces=set(); networks4=[]; networks6=[]
    for i,z in enumerate(zones):
        if not isinstance(z,dict): errors.append(f"Zóna {i}: neplatný objekt."); continue
        name,iface=z.get("name"),z.get("interface")
        if not isinstance(name,str) or not NAME_RE.fullmatch(name) or name in names:
            errors.append(f"Zóna {i}: neplatný nebo duplicitní název.")
        else: names.add(name)
        if not isinstance(iface,str) or not IFACE_RE.fullmatch(iface) or iface in interfaces:
            errors.append(f"Zóna {i}: neplatné nebo duplicitní rozhraní.")
        else: interfaces.add(iface)
        try:
            net=ipaddress.ip_network(z.get("ipv4_network"),strict=True)
            if net.version != 4 or net.is_loopback or net.is_link_local or net.is_multicast or net.is_unspecified: raise ValueError()
            if any(net.overlaps(existing) for existing in networks4): errors.append(f"Zóna {name if isinstance(name,str) else i}: IPv4 síť se překrývá s jinou zónou.")
            networks4.append(net)
        except (ValueError,TypeError):
            errors.append(f"Zóna {name if isinstance(name,str) else i}: neplatná IPv4 síť.")
        p6=z.get("ipv6_prefix","")
        if p6:
            try:
                net6=ipaddress.IPv6Network(p6,strict=True)
                if net6.prefixlen != 64 or net6.is_multicast or net6.is_link_local or net6.is_unspecified or net6.is_loopback: raise ValueError()
                if any(net6.overlaps(existing) for existing in networks6): errors.append(f"Zóna {name if isinstance(name,str) else i}: IPv6 prefix se překrývá s jinou zónou.")
                networks6.append(net6)
            except (ValueError,TypeError): errors.append(f"Zóna {name if isinstance(name,str) else i}: IPv6 prefix musí být platná síť /64.")
    management = data.get("management_access")
    if management is not None:
        if not isinstance(management, dict):
            errors.append("Management access musí být objekt.")
        else:
            iface = management.get("interface")
            if not isinstance(iface, str) or not IFACE_RE.fullmatch(iface):
                errors.append("Management access: neplatné síťové rozhraní.")
            try:
                source = ipaddress.ip_network(management.get("source_network"), strict=True)
                if (source.is_multicast or source.is_unspecified or source.is_loopback
                        or source.is_link_local):
                    raise ValueError()
            except (ValueError, TypeError):
                errors.append("Management access: source_network musí být platná IPv4/IPv6 síť bez host bitů.")
            if management.get("protocol") not in ("tcp", "udp"):
                errors.append("Management access: protocol musí být tcp nebo udp.")
            port = management.get("port")
            if type(port) is not int or not 1 <= port <= 65535:
                errors.append("Management access: port musí být celé číslo 1–65535.")

    for i,r in enumerate(rules):
        if not isinstance(r,dict): errors.append(f"Pravidlo {i}: neplatný objekt."); continue
        src,dst=r.get("from"),r.get("to")
        if not isinstance(src,str) or not isinstance(dst,str) or src not in names or dst not in names or src==dst:
            errors.append(f"Pravidlo {i}: zdroj a cíl musí být různé existující zóny.")
        proto=r.get("protocol")
        if proto not in ("any","tcp","udp","icmp","icmpv6"):
            errors.append(f"Pravidlo {i}: nepodporovaný protokol.")
        ports=r.get("ports",[])
        if not isinstance(ports,list) or (ports and proto not in PROTOCOLS) or len(ports)>32:
            errors.append(f"Pravidlo {i}: porty lze zadat pouze pro TCP/UDP (max. 32).")
        elif any(type(p) is not int or not 1<=p<=65535 for p in ports) or (all(type(p) is int for p in ports) and len(set(ports))!=len(ports)):
            errors.append(f"Pravidlo {i}: porty musí být unikátní čísla 1–65535.")
        if r.get("action")!="allow": errors.append(f"Pravidlo {i}: podporována je pouze akce allow; ostatní provoz je implicitně blokován.")
        description=r.get("description","")
        if (not isinstance(description,str) or len(description)>120
                or any(ord(ch)<32 or ord(ch)==127 or ch in ('"', chr(92)) for ch in description)):
            errors.append(f"Pravidlo {i}: popis smí mít nejvýše 120 znaků a nesmí obsahovat řídicí znaky, uvozovky ani zpětná lomítka.")
    return errors

def render_zones(data: dict[str, Any]) -> str:
    errors=validate_zones(data)
    if errors: raise ValueError("\n".join(errors))
    by_name={z["name"]:z for z in data["zones"]}
    lines=["# router-control multi-zone firewall draft",
      "# GENERATED FILE: NOT APPLIED. Default deny; review before deployment.",
      "# Inert regular chain: no hook until a separately reviewed dispatcher calls it.",
      "table inet router_control_zones {","    chain zone_forward {",
      "        ct state established,related accept comment \\"" + OWNER_MARKER + "\\"","        ct state invalid drop"]
    for r in data["rules"]:
        src,dst=by_name[r["from"]],by_name[r["to"]]
        base=f'iifname "{src["interface"]}" oifname "{dst["interface"]}"'
        proto=r["protocol"]
        if proto=="tcp" or proto=="udp":
            base+=f" {proto}"
            if r.get("ports"): base+=" dport { "+", ".join(str(p) for p in sorted(r["ports"]))+" }"
        elif proto=="icmp": base+=" meta l4proto icmp"
        elif proto=="icmpv6": base+=" meta l4proto ipv6-icmp"
        lines.append("        "+base+" accept"+(f' comment "{r["description"].replace(chr(34), "")}"' if r.get("description") else ""))
    lines += ["        # default deny when called by a managed dispatcher","        drop","    }","}"]
    return "\n".join(lines)+"\n"

def main() -> int:
    p=argparse.ArgumentParser(description=__doc__); sub=p.add_subparsers(dest="cmd",required=True)
    v=sub.add_parser("validate"); v.add_argument("path")
    r=sub.add_parser("render"); r.add_argument("path")
    a=p.parse_args()
    try:
        with open(a.path,encoding="utf-8") as f: data=json.load(f)
        errors=validate_zones(data)
        if errors: raise ValueError("\n".join(errors))
        if a.cmd=="render": print(render_zones(data),end="")
        else: print("Zónová politika je platná; aktivní firewall nebyl změněn.")
        return 0
    except (OSError,ValueError,json.JSONDecodeError) as e:
        print(f"CHYBA: {e}"); return 1
if __name__=="__main__": raise SystemExit(main())
