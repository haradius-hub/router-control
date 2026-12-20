"""Pure IPv4/IPv6 validation helpers for router-control.

This module performs validation only. It never changes interfaces, routes,
firewall rules, or system configuration.
"""
from __future__ import annotations

import ipaddress
from typing import Union

IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]
IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]
IPInterface = Union[ipaddress.IPv4Interface, ipaddress.IPv6Interface]


def parse_interface(value: str, version: int | None = None) -> IPInterface:
    """Parse an interface address including its prefix (for example 192.0.2.1/24)."""
    interface = ipaddress.ip_interface(value)
    if version is not None and interface.version != version:
        raise ValueError(f"Expected IPv{version} address")
    return interface


def parse_network(value: str, version: int | None = None) -> IPNetwork:
    """Parse a network in CIDR notation; host bits are rejected."""
    network = ipaddress.ip_network(value, strict=True)
    if version is not None and network.version != version:
        raise ValueError(f"Expected IPv{version} network")
    return network


def networks_overlap(first: str, second: str) -> bool:
    """Return whether two CIDR networks overlap; mixed address families do not."""
    a = parse_network(first)
    b = parse_network(second)
    return a.version == b.version and a.overlaps(b)


def validate_gateway(gateway: str, interface: str) -> IPAddress:
    """Validate a gateway against an interface prefix.

    IPv4 gateways must be inside the interface network and cannot be the
    network or broadcast address. IPv6 gateways must be inside the prefix,
    except that a link-local gateway is also accepted (common for IPv6 routers).
    """
    address = ipaddress.ip_address(gateway)
    local = parse_interface(interface)
    if address.version != local.version:
        raise ValueError("Gateway and interface use different IP versions")
    if address.is_unspecified or address.is_multicast or address.is_loopback:
        raise ValueError("Gateway must be a usable unicast address")

    if address.version == 4:
        if address not in local.network:
            raise ValueError("IPv4 gateway is outside the interface network")
        if address in (local.network.network_address, local.network.broadcast_address):
            raise ValueError("IPv4 gateway cannot be the network or broadcast address")
    elif address not in local.network and not address.is_link_local:
        raise ValueError("IPv6 gateway must be inside the prefix or link-local")
    return address
