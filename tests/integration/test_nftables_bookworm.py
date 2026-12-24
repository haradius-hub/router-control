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
        "rules": [],
    }
    rendered = render_zones(policy)

    # This applies only an inert regular chain in the isolated network namespace.
    run(["nft", "-f", "-"], input_text=rendered)
    output = run(["nft", "-j", "list", "ruleset"])
    ruleset = json.loads(output)

    ownership = inspect_table_ownership(ruleset)
    if ownership.get("status") != "owned" or ownership.get("owned") is not True:
        raise AssertionError(\n            "nftables 1.0.6 JSON did not preserve ownership marker: "\n            f"{ownership}; first target rules={target_rules[:3]!r}"\n        )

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
    if not target_rules or target_rules[0].get("comment") != OWNER_MARKER:
        raise AssertionError("The first baseline rule comment was not returned exactly by nft -j.")
    expected_expr = [
        {"match": {
            "left": {"ct": {"key": "state"}},
            "op": "in",
            "right": {"set": ["established", "related"]},
        }},
        {"accept": None},
    ]
    if target_rules[0].get("expr") != expected_expr:
        raise AssertionError(f"Unexpected baseline JSON expression: {target_rules[0].get('expr')}")

    print(f"PASS: {version}; exact rule.comment and baseline expression round-trip through nft -j list ruleset.")
    print("PASS: ownership inspector recognizes the table; no hook or host ruleset was changed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
