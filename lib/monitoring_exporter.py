#!/usr/bin/env python3
"""Read-only Prometheus textfile exporter for router-control host metrics."""
from __future__ import annotations

import argparse
import glob
import os
import shutil
from pathlib import Path
from typing import Callable


class MonitoringError(RuntimeError):
    """A required local metric source could not be read safely."""


def _read_int(path: Path) -> int | None:
    try:
        value = path.read_text(encoding="ascii").strip()
        return int(value) if value.isdecimal() else None
    except OSError:
        return None


def _label(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def collect_metrics(
    *,
    proc_root: str | Path = "/proc",
    sys_root: str | Path = "/sys",
    mountpoint: str = "/",
    disk_usage: Callable[[str], object] = shutil.disk_usage,
) -> str:
    proc = Path(proc_root)
    sysfs = Path(sys_root)
    lines = [
        "# HELP router_control_up Exporter completed successfully.",
        "# TYPE router_control_up gauge",
        "router_control_up 1",
    ]

    try:
        uptime_text = (proc / "uptime").read_text(encoding="ascii").split()
        uptime = float(uptime_text[0])
        if uptime < 0:
            raise ValueError("negative uptime")
    except (OSError, ValueError, IndexError) as exc:
        raise MonitoringError(f"Nelze přečíst /proc/uptime: {exc}") from exc
    lines += [
        "# HELP router_control_uptime_seconds System uptime in seconds.",
        "# TYPE router_control_uptime_seconds gauge",
        f"router_control_uptime_seconds {uptime:.2f}",
    ]

    memory: dict[str, int] = {}
    try:
        for line in (proc / "meminfo").read_text(encoding="ascii").splitlines():
            key, _, rest = line.partition(":")
            fields = rest.split()
            if key in {"MemTotal", "MemAvailable"} and fields and fields[0].isdecimal():
                memory[key] = int(fields[0]) * 1024
    except OSError as exc:
        raise MonitoringError(f"Nelze přečíst /proc/meminfo: {exc}") from exc
    if not {"MemTotal", "MemAvailable"} <= memory.keys():
        raise MonitoringError("V /proc/meminfo chybí MemTotal nebo MemAvailable.")
    lines += [
        "# HELP router_control_memory_bytes Host memory in bytes.",
        "# TYPE router_control_memory_bytes gauge",
        f'router_control_memory_bytes{{state="total"}} {memory["MemTotal"]}',
        f'router_control_memory_bytes{{state="available"}} {memory["MemAvailable"]}',
        f'router_control_memory_bytes{{state="used"}} {max(0, memory["MemTotal"] - memory["MemAvailable"])}',
    ]

    try:
        usage = disk_usage(mountpoint)
        total, used, free = int(usage.total), int(usage.used), int(usage.free)
    except (OSError, AttributeError, TypeError, ValueError) as exc:
        raise MonitoringError(f"Nelze zjistit využití filesystému {mountpoint}: {exc}") from exc
    lines += [
        "# HELP router_control_filesystem_bytes Root filesystem capacity in bytes.",
        "# TYPE router_control_filesystem_bytes gauge",
        f'router_control_filesystem_bytes{{mountpoint="{_label(mountpoint)}",state="total"}} {total}',
        f'router_control_filesystem_bytes{{mountpoint="{_label(mountpoint)}",state="used"}} {used}',
        f'router_control_filesystem_bytes{{mountpoint="{_label(mountpoint)}",state="free"}} {free}',
    ]

    net_base = sysfs / "class" / "net"
    if net_base.is_dir():
        rx_values, tx_values = [], []
        for iface_dir in sorted(net_base.iterdir()):
            iface = iface_dir.name
            if not iface or any(ch in iface for ch in "\r\n"):
                continue
            rx = _read_int(iface_dir / "statistics" / "rx_bytes")
            tx = _read_int(iface_dir / "statistics" / "tx_bytes")
            if rx is not None:
                rx_values.append((iface, rx))
            if tx is not None:
                tx_values.append((iface, tx))
        lines += [
            "# HELP router_control_network_receive_bytes_total Bytes received per interface since boot.",
            "# TYPE router_control_network_receive_bytes_total counter",
        ]
        lines.extend(
            f'router_control_network_receive_bytes_total{{interface="{_label(name)}"}} {value}'
            for name, value in rx_values
        )
        lines += [
            "# HELP router_control_network_transmit_bytes_total Bytes transmitted per interface since boot.",
            "# TYPE router_control_network_transmit_bytes_total counter",
        ]
        lines.extend(
            f'router_control_network_transmit_bytes_total{{interface="{_label(name)}"}} {value}'
            for name, value in tx_values
        )

    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mountpoint", default="/", help="filesystém pro měření kapacity")
    args = parser.parse_args()
    try:
        print(collect_metrics(mountpoint=args.mountpoint), end="")
    except MonitoringError as exc:
        parser.exit(2, f"CHYBA monitoringu: {exc}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
