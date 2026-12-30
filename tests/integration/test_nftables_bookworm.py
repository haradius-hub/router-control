"""Disposable Debian Bookworm/nftables 1.0.6 JSON compatibility test.

Run only inside a disposable network namespace. The test creates one inert
regular chain and never installs a hook or changes the host network namespace.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from lib.firewall_zones import render_zones
from lib.firewall_zones_ownership import OWNER_MARKER, inspect_table_ownership
from lib.firewall_zones_snapshot import build_firewall_snapshot
from lib.firewall_zones_restore import canonicalize_restorable_snapshot
from lib.firewall_zones_restore_batch import build_atomic_restore_batch
from lib.firewall_nft_batch_check import check_rollback_batch


def run(command: list[str], *, input_text: str | None = None) -> str:
    result = subprocess.run(
        command,
        input=input_text,
        text=True,
        capture_output=True,
        check=False,
        timeout=15,
    )
    if result.returncode != 0:
        raise RuntimeError(
            f"Command failed ({result.returncode}): {' '.join(command)}: "
            f"{(result.stderr or result.stdout).strip()[:1000]}"
        )
    return result.stdout


def main() -> int:
    if os.geteuid() != 0:
        raise RuntimeError("Integration test must run as root inside a disposable network namespace.")

    version = run(["nft", "--version"]).strip()
    if not re.search(r"v1\.0\.6(?:\s|$)", version):
        raise RuntimeError(f"Expected Debian Bookworm nftables 1.0.6, got: {version}")

    policy = {
        "schema_version": 1,
        "zones": [
            {"name": "lan", "interface": "testlan0", "ipv4_network": "192.0.2.0/24"},
            {"name": "wan", "interface": "testwan0", "ipv4_network": "198.51.100.0/24"},
        ],
        "rules": [
            {
                "from": "lan",
                "to": "wan",
                "protocol": "tcp",
                "ports": [80, 443],
                "action": "allow",
            },
            {
                "from": "lan",
                "to": "wan",
                "protocol": "icmp",
                "action": "allow",
            },
            {
                "from": "wan",
                "to": "lan",
                "protocol": "icmpv6",
                "action": "allow",
            }
        ],
    }
    rendered = render_zones(policy)

    # This applies only an inert regular chain in the isolated network namespace.
    run(["nft", "-f", "-"], input_text=rendered)
    output = run(["nft", "-j", "list", "ruleset"])
    ruleset = json.loads(output)

    target_rules = [
        item["rule"]
        for item in ruleset["nftables"]
        if isinstance(item, dict)
        and "rule" in item
        and isinstance(item["rule"], dict)
        and item["rule"].get("family") == "inet"
        and item["rule"].get("table") == "router_control_zones"
        and item["rule"].get("chain") == "zone_forward"
    ]

    ownership = inspect_table_ownership(ruleset)
    if ownership.get("status") != "owned" or ownership.get("owned") is not True:
        raise AssertionError(
            "nftables 1.0.6 JSON did not preserve ownership marker: "
            f"{ownership}; first target rules={target_rules[:3]!r}"
        )
    if not target_rules or target_rules[0].get("comment") != OWNER_MARKER:
        raise AssertionError("The first baseline rule comment was not returned exactly by nft -j.")
    expected_expr = [
        {"match": {
            "left": {"ct": {"key": "state"}},
            "op": "in",
            "right": ["established", "related"],
        }},
        {"accept": None},
    ]
    if target_rules[0].get("expr") != expected_expr:
        raise AssertionError(f"Unexpected baseline JSON expression: {target_rules[0].get('expr')}")

    port_matches = [
        item["match"]
        for rule in target_rules
        for item in rule.get("expr", [])
        if isinstance(item, dict)
        and isinstance(item.get("match"), dict)
        and item["match"].get("left") == {
            "payload": {"protocol": "tcp", "field": "dport"}
        }
    ]
    if not port_matches or port_matches[0].get("op") != "==" or port_matches[0].get("right") != {"set": [80, 443]}:
        raise AssertionError(f"Unexpected TCP destination-port JSON: {port_matches!r}")

    l4proto_values = [
        item["match"].get("right")
        for rule in target_rules
        for item in rule.get("expr", [])
        if isinstance(item, dict)
        and isinstance(item.get("match"), dict)
        and item["match"].get("left") == {"meta": {"key": "l4proto"}}
    ]
    if not {1, 58}.issubset(set(l4proto_values)):
        raise AssertionError(f"ICMP/ICMPv6 JSON expressions missing: {l4proto_values!r}")

    snapshot = build_firewall_snapshot(ruleset, transaction_id="bookworm-json-check")
    canonical = canonicalize_restorable_snapshot(snapshot)
    if not canonical:
        raise AssertionError("Canonicalizer returned an empty payload for the actual nftables JSON.")

    # Check-only validation of the exact removal form for a prior absent
    # state. This invokes nft -c only and leaves the isolated table untouched.
    removal_check = check_rollback_batch(
        "delete table inet router_control_zones\n"
    )
    if not removal_check.get("checked") or removal_check.get("applied") or removal_check.get("mutated"):
        raise AssertionError("Delete-only nftables check did not remain check-only.")

    after_removal_check = json.loads(run(["nft", "-j", "list", "ruleset"]))
    if inspect_table_ownership(after_removal_check).get("status") != "owned":
        raise AssertionError("nft -c unexpectedly changed or removed the owned table.")

    # Replace the exact owned table in one nft -f transaction. This is still
    # isolated to this disposable network namespace and has no base-chain hook.
    batch = build_atomic_restore_batch(snapshot)
    if "flush ruleset" in batch or "inet filter" in batch:
        raise AssertionError("Restore batch escaped the router-control table scope.")
    run(["nft", "-f", "-"], input_text=batch)
    restored = json.loads(run(["nft", "-j", "list", "ruleset"]))
    restored_snapshot = build_firewall_snapshot(
        restored, transaction_id="bookworm-json-restored"
    )
    restored_canonical = canonicalize_restorable_snapshot(restored_snapshot)
    if json.loads(canonical) != {
        **json.loads(restored_canonical),
        "schema": json.loads(canonical)["schema"],
    }:
        raise AssertionError("Atomic restore batch did not reproduce the canonical owned table.")

    print(f"PASS: {version}; exact rule.comment and baseline expression round-trip through nft -j list ruleset.")
    print("PASS: strict restore batch atomically replaces only inet router_control_zones and reproduces its canonical snapshot.")
    print("PASS: exact delete-only rollback form passes nft -c without applying changes.")
    print("PASS: ownership inspector recognizes the table; no hook or host ruleset was changed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
