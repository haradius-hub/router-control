#!/usr/bin/env python3
"""Read-only preflight report for router-control; never changes host state."""
from __future__ import annotations

import argparse
import grp
import os
import platform
import shutil
import socket
import stat
import sys
from pathlib import Path
from typing import Callable


def collect_preflight(
    *,
    os_release_path: str | Path = "/etc/os-release",
    proc_root: str | Path = "/proc",
    sys_root: str | Path = "/sys",
    systemd_path: str | Path = "/run/systemd/system",
    socket_path: str | Path = "/run/router-control/broker.sock",
    group_lookup: Callable[[str], object] = grp.getgrnam,
    executable_lookup: Callable[[str], str | None] = shutil.which,
    effective_uid: int | None = None,
    peercred_available: bool | None = None,
) -> list[tuple[str, str, str]]:
    """Return (status, check, detail) records using read-only local inspection."""
    results: list[tuple[str, str, str]] = []

    def add(status: str, name: str, detail: str) -> None:
        results.append((status, name, detail))

    uid = os.geteuid() if effective_uid is None else effective_uid
    add("INFO", "Uživatel", f"UID {uid}" + (" (root)" if uid == 0 else " (běžný uživatel)"))
    add("INFO", "Architektura", f"{platform.machine()} / Python {sys.version.split()[0]}")

    release = {}
    try:
        for line in Path(os_release_path).read_text(encoding="utf-8").splitlines():
            key, sep, value = line.partition("=")
            if sep:
                release[key] = value.strip().strip('"')
        add("OK", "Operační systém", f"{release.get('PRETTY_NAME', 'neznámý')}")
    except OSError:
        add("WARN", "Operační systém", "Soubor os-release není dostupný.")

    if Path(systemd_path).is_dir():
        add("OK", "systemd", "Systémový systemd runtime je dostupný.")
    else:
        add("WARN", "systemd", "Není detekován /run/systemd/system.")

    proc = Path(proc_root)
    for name in ("uptime", "meminfo", "net/route"):
        if (proc / name).is_file():
            add("OK", f"/proc/{name}", "Soubor je dostupný pro čtení.")
        else:
            add("FAIL", f"/proc/{name}", "Soubor chybí nebo není čitelný.")

    net = Path(sys_root) / "class" / "net"
    if net.is_dir():
        names = sorted(p.name for p in net.iterdir() if p.is_dir())
        add("OK" if names else "WARN", "Síťová rozhraní", ", ".join(names) if names else "Žádné rozhraní nebylo nalezeno.")
    else:
        add("FAIL", "Síťová rozhraní", "sysfs /class/net není dostupné.")

    try:
        group = group_lookup("router-control-broker")
        add("OK", "Transportní skupina", f"router-control-broker (GID {group.gr_gid})")
    except KeyError:
        add("WARN", "Transportní skupina", "Zatím neexistuje; vytvoří ji správa rolí.")
    except OSError:
        add("FAIL", "Transportní skupina", "Systémové skupiny nelze načíst.")

    available = hasattr(socket, "SO_PEERCRED") if peercred_available is None else peercred_available
    add("OK" if available else "FAIL", "SO_PEERCRED", "Podporováno." if available else "Chybí podpora kernelových credentials.")

    sock = Path(socket_path)
    try:
        info = sock.lstat()
        if stat.S_ISSOCK(info.st_mode):
            add("OK", "Broker socket", f"Socket existuje; režim {stat.S_IMODE(info.st_mode):04o}, UID {info.st_uid}, GID {info.st_gid}.")
        else:
            add("FAIL", "Broker socket", "Cesta existuje, ale není Unix socket.")
    except FileNotFoundError:
        add("INFO", "Broker socket", "Zatím neexistuje; služba možná není nainstalována nebo spuštěna.")
    except OSError:
        add("WARN", "Broker socket", "Socket nelze zkontrolovat.")

    for command in ("bash", "python3", "whiptail", "ip", "systemctl"):
        found = executable_lookup(command)
        required = command in {"bash", "python3"}
        add("OK" if found else ("FAIL" if required else "WARN"),
            f"Příkaz {command}", found or ("Povinný příkaz chybí." if required else "Volitelný příkaz není nainstalován."))

    return results


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--socket", default="/run/router-control/broker.sock")
    args = parser.parse_args()
    results = collect_preflight(socket_path=args.socket)
    print("router-control – předletová kontrola (bez změn systému)")
    for status, name, detail in results:
        print(f"[{status:4}] {name}: {detail}")
    failures = sum(status == "FAIL" for status, _, _ in results)
    warnings = sum(status == "WARN" for status, _, _ in results)
    print(f"\nSouhrn: {failures} blokujících nálezů, {warnings} upozornění.")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
