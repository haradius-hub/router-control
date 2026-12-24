import json
import subprocess
import unittest

from lib.firewall_zones_preflight import (
    FirewallZonesPreflightError,
    inspect_zone_environment,
)


def policy():
    return {
        "schema_version": 1,
        "zones": [
            {"name": "lan", "interface": "enp2s0", "ipv4_network": "192.168.50.0/24"},
            {"name": "wan", "interface": "enp1s0", "ipv4_network": "198.51.100.0/24"},
        ],
        "rules": [
            {"from": "lan", "to": "wan", "action": "allow", "protocol": "tcp", "ports": [443]}
        ],
    }


def fake_runner(*, links=None, ruleset=None, failures=None):
    calls = []
    failures = failures or {}

    def run(args, **kwargs):
        calls.append(args)
        key = args[0]
        if key in failures:
            raise failures[key]
        payload = links if key == "ip" else ruleset
        return subprocess.CompletedProcess(args, 0, json.dumps(payload), "")

    run.calls = calls
    return run


class FirewallZonesPreflightTests(unittest.TestCase):
    def test_read_only_preflight_reports_existing_interfaces_and_forward_chains(self):
        runner = fake_runner(
            links=[{"ifname": "enp1s0"}, {"ifname": "enp2s0"}],
            ruleset={"nftables": [
                {"table": {"family": "inet", "name": "filter"}},
                {"chain": {"family": "inet", "table": "filter", "name": "forward",
                           "hook": "forward", "prio": 0, "policy": "drop"}},
            ]},
        )
        result = inspect_zone_environment(policy(), runner=runner)
        self.assertFalse(result["ready"])
        self.assertEqual(result["existing_forward_chains"][0]["name"], "forward")
        self.assertTrue(any("forward base chainy" in error for error in result["errors"]))
        self.assertFalse(result["applied"])
        self.assertFalse(result["mutated"])
        self.assertEqual(runner.calls, [
            ["ip", "-j", "link", "show"], ["nft", "-j", "list", "ruleset"]
        ])

    def test_malformed_forward_base_chain_fails_closed(self):
        runner = fake_runner(
            links=[{"ifname": "enp1s0"}, {"ifname": "enp2s0"}],
            ruleset={"nftables": [
                {"chain": {"family": "inet", "table": "filter", "name": "forward",
                           "hook": "forward", "policy": "drop"}}
            ]},
        )
        with self.assertRaises(FirewallZonesPreflightError):
            inspect_zone_environment(policy(), runner=runner)

    def test_malformed_chain_object_fails_closed(self):
        runner = fake_runner(
            links=[{"ifname": "enp1s0"}, {"ifname": "enp2s0"}],
            ruleset={"nftables": [{"chain": "not-an-object"}]},
        )
        with self.assertRaises(FirewallZonesPreflightError):
            inspect_zone_environment(policy(), runner=runner)

    def test_regular_chain_with_incomplete_identity_fails_closed(self):
        runner = fake_runner(
            links=[{"ifname": "enp1s0"}, {"ifname": "enp2s0"}],
            ruleset={"nftables": [
                {"chain": {"family": "inet", "table": "filter", "name": ""}}
            ]},
        )
        with self.assertRaises(FirewallZonesPreflightError):
            inspect_zone_environment(policy(), runner=runner)

    def test_regular_chain_with_complete_identity_is_inventory_only(self):
        runner = fake_runner(
            links=[{"ifname": "enp1s0"}, {"ifname": "enp2s0"}],
            ruleset={"nftables": [
                {"chain": {"family": "inet", "table": "filter", "name": "input"}}
            ]},
        )
        result = inspect_zone_environment(policy(), runner=runner)
        self.assertTrue(result["ready"])
        self.assertEqual(result["existing_base_chains"], [])

    def test_malformed_nftables_entry_fails_closed(self):
        runner = fake_runner(
            links=[{"ifname": "enp1s0"}, {"ifname": "enp2s0"}],
            ruleset={"nftables": ["not-an-object"]},
        )
        with self.assertRaises(FirewallZonesPreflightError):
            inspect_zone_environment(policy(), runner=runner)

    def test_missing_interface_blocks_preflight(self):
        runner = fake_runner(
            links=[{"ifname": "enp1s0"}],
            ruleset={"nftables": []},
        )
        result = inspect_zone_environment(policy(), runner=runner)
        self.assertFalse(result["ready"])
        self.assertEqual(result["missing_interfaces"], ["enp2s0"])

    def test_existing_managed_table_name_blocks_preflight(self):
        runner = fake_runner(
            links=[{"ifname": "enp1s0"}, {"ifname": "enp2s0"}],
            ruleset={"nftables": [
                {"table": {"family": "inet", "name": "router_control_zones"}}
            ]},
        )
        result = inspect_zone_environment(policy(), runner=runner)
        self.assertFalse(result["ready"])
        self.assertTrue(result["table_collision"])
        self.assertEqual(result["table_ownership"]["status"], "unknown_unmarked")

    def test_unknown_marker_blocks_preflight(self):
        runner = fake_runner(
            links=[{"ifname": "enp1s0"}, {"ifname": "enp2s0"}],
            ruleset={"nftables": [
                {"table": {"family": "inet", "name": "router_control_zones"}},
                {"chain": {"family": "inet", "table": "router_control_zones",
                           "name": "zone_forward"}},
                {"rule": {"family": "inet", "table": "router_control_zones",
                          "chain": "zone_forward", "comment": "router-control;owner=router-control;schema=99",
                          "expr": [
                              {"match": {"left": {"ct": {"key": "state"}}, "op": "in",
                                         "right": {"set": ["established", "related"]}}},
                              {"accept": None},
                          ]}},
            ]},
        )
        result = inspect_zone_environment(policy(), runner=runner)
        self.assertFalse(result["ready"])
        self.assertEqual(result["table_ownership"]["status"], "unknown_marker")

    def test_foreign_table_comment_blocks_preflight(self):
        runner = fake_runner(
            links=[{"ifname": "enp1s0"}, {"ifname": "enp2s0"}],
            ruleset={"nftables": [
                {"table": {"family": "inet", "name": "router_control_zones"}},
                {"chain": {"family": "inet", "table": "router_control_zones",
                           "name": "zone_forward"}},
                {"rule": {"family": "inet", "table": "router_control_zones",
                          "chain": "zone_forward", "comment": "managed by another firewall",
                          "expr": [{"drop": None}]}},
            ]},
        )
        result = inspect_zone_environment(policy(), runner=runner)
        self.assertFalse(result["ready"])
        self.assertEqual(result["table_ownership"]["status"], "foreign")

    def test_command_failure_fails_closed(self):
        runner = fake_runner(
            links=[{"ifname": "enp1s0"}, {"ifname": "enp2s0"}],
            ruleset={"nftables": []},
            failures={"nft": FileNotFoundError()},
        )
        with self.assertRaises(FirewallZonesPreflightError):
            inspect_zone_environment(policy(), runner=runner)

    def test_invalid_policy_is_rejected_before_system_commands(self):
        runner = fake_runner(links=[], ruleset={"nftables": []})
        invalid = policy()
        invalid["zones"][0]["interface"] = "bad interface"
        with self.assertRaises(FirewallZonesPreflightError):
            inspect_zone_environment(invalid, runner=runner)
        self.assertEqual(runner.calls, [])

    def test_exact_owned_table_still_blocks_application_in_this_phase(self):
        from lib.firewall_zones_ownership import OWNER_MARKER
        runner = fake_runner(
            links=[{"ifname": "enp1s0"}, {"ifname": "enp2s0"}],
            ruleset={"nftables": [
                {"table": {"family": "inet", "name": "router_control_zones"}},
                {"chain": {"family": "inet", "table": "router_control_zones",
                           "name": "zone_forward"}},
                {"rule": {"family": "inet", "table": "router_control_zones",
                          "chain": "zone_forward", "comment": OWNER_MARKER,
                          "expr": [
                              {"match": {"left": {"ct": {"key": "state"}}, "op": "in",
                                         "right": {"set": ["established", "related"]}}},
                              {"accept": None},
                          ]}},
            ]},
        )
        result = inspect_zone_environment(policy(), runner=runner)
        self.assertFalse(result["ready"])
        self.assertEqual(result["table_ownership"]["status"], "owned")
        self.assertFalse(result["applied"])
        self.assertFalse(result["mutated"])


if __name__ == "__main__":
    unittest.main()
