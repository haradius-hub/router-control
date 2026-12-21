"""Pure read-only status and diagnostics collectors for the broker."""
from __future__ import annotations
import shutil
from pathlib import Path
from typing import Callable

def collect_status(*, proc_root: str | Path = "/proc", sys_root: str | Path = "/sys",
                   mountpoint: str = "/", disk_usage: Callable[[str], object] = shutil.disk_usage) -> str:
    proc, sysfs = Path(proc_root), Path(sys_root)
    uptime = (proc / "uptime").read_text(encoding="ascii").split()[0]
    memory = {}
    for line in (proc / "meminfo").read_text(encoding="ascii").splitlines():
        key, _, rest = line.partition(":")
        fields = rest.split()
        if key in {"MemTotal", "MemAvailable"} and fields and fields[0].isdecimal():
            memory[key] = int(fields[0]) * 1024
    if not {"MemTotal", "MemAvailable"} <= memory.keys():
        raise ValueError("Chybí údaje o paměti.")
    disk = disk_usage(mountpoint)
    lines = [
        f"Provozní doba (s): {float(uptime):.2f}",
        f"RAM celkem (B): {memory['MemTotal']}",
        f"RAM dostupná (B): {memory['MemAvailable']}",
        f"RAM použitá (B): {max(0, memory['MemTotal'] - memory['MemAvailable'])}",
        f"Kořenový filesystem celkem (B): {int(disk.total)}",
        f"Kořenový filesystem použito (B): {int(disk.used)}",
        f"Kořenový filesystem volno (B): {int(disk.free)}",
        "", "Síťová rozhraní:"
    ]
    net = sysfs / "class" / "net"
    if net.is_dir():
        for iface in sorted(net.iterdir()):
            try:
                state = (iface / "operstate").read_text(encoding="ascii").strip()
            except OSError:
                state = "neznámý"
            lines.append(f"{iface.name}: {state}")
    else:
        lines.append("sysfs síťová rozhraní nejsou dostupná.")
    return "\n".join(lines) + "\n"

def collect_diagnostics(*, proc_root: str | Path = "/proc") -> str:
    import ipaddress
    proc = Path(proc_root)
    lines = ["Výchozí IPv4 trasy (/proc/net/route):"]
    try:
        rows = (proc / "net" / "route").read_text(encoding="ascii").splitlines()
    except OSError as exc:
        raise ValueError("Nelze přečíst tabulku IPv4 tras.") from exc
    for row in rows[1:]:
        fields = row.split()
        if len(fields) < 8:
            continue
        iface, destination, gateway, flags, _, _, metric, mask = fields[:8]
        try:
            dest = str(ipaddress.IPv4Address(int.from_bytes(bytes.fromhex(destination), "little")))
            gw = str(ipaddress.IPv4Address(int.from_bytes(bytes.fromhex(gateway), "little")))
            netmask = str(ipaddress.IPv4Address(int.from_bytes(bytes.fromhex(mask), "little")))
        except ipaddress.AddressValueError:
            continue
        lines.append(f"{iface}: cíl={dest}, brána={gw}, maska={netmask}, flags={flags}, metric={metric}")
    if len(lines) == 1:
        lines.append("Žádné záznamy.")
    lines += ["", "IPv4 sousedé (/proc/net/arp):"]
    try:
        arp_rows = (proc / "net" / "arp").read_text(encoding="ascii").splitlines()
    except OSError:
        arp_rows = []
    for row in arp_rows[1:]:
        fields = row.split()
        if len(fields) >= 6:
            ip, _, flags, mac, mask, iface = fields[:6]
            lines.append(f"{iface}: IP={ip}, MAC={mac}, flags={flags}, maska={mask}")
    if len(arp_rows) <= 1:
        lines.append("Žádné záznamy nebo tabulka není dostupná.")
    return "\n".join(lines) + "\n"
