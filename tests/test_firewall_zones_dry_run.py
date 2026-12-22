import json
import subprocess
import unittest

from lib.firewall_zones_dry_run import build_zone_dry_run
from lib.firewall_zones_preflight import FirewallZonesPreflightError


def policy():
    return {
        "schema_version": 1,
        "zones": [
            {"name": "lan", "interface": "enp2s0", "ipv4_network": "192.168.50.0/24"},
            {"name": "guest", "interface": "enp3s0", "ipv4_network": "192.168.60.0/24"},
            {"name": "wan", "interface": "enp1s0", "ipv4_network": "198.51.100.0/24"},
        ],
        "rules": [
            {"from": "lan", "to": "wan", "action": "allow", "protocol": "tcp",
             "ports": [443, 80], "description": "web"}
        ],
    }


def fake_runner(*, links=None, ruleset=None, failure=None):
    calls = []

    def run(args, **kwargs):
        calls.append(args)
        if failure and args[0] == failure:
            raise FileNotFoundError(args[0])
        payload = links if args[0] == "ip" else ruleset
        return subprocess.CompletedProcess(args, 0, json.dumps(payload), "")

    run.calls = calls
    return run


class FirewallZonesDryRunTests(unittest.TestCase):
    def setUp(self):
        self.runner = fake_runner(
            links=[{"ifname": "enp1s0"}, {"ifname": "enp2s0"}, {"ifname": "enp3s0"}],
            ruleset={"nftables": [
                {"table": {"family": "inet", "name": "filter"}},
                {"table": {"family": "ip", "name": "nat"}},
                {"chain": {"family": "inet", "table": "filter", "name": "forward",
                           "hook": "forward", "prio": 0, "policy": "drop"}},
                {"chain": {"family": "ip", "table": "nat", "name": "postrouting",
                           "hook": "postrouting", "prio": 100, "policy": "accept"}},
            ]},
        )

    def test_report_contains_rendered_policy_and_traffic_matrix(self):
        report = build_zone_dry_run(policy(), runner=self.runner)
        self.assertFalse(report["ready_for_manual_review"])
        self.assertTrue(any("forward base chainy" in error
                            for error in report["preflight"]["errors"]))
        self.assertIn("chain zone_forward", report["proposed_nftables"])
        lan_to_wan = next(item for item in report["traffic_policy"] if item["from"] == "lan" and item["to"] == "wan")
        lan_to_guest = next(item for item in report["traffic_policy"] if item["from"] == "lan" and item["to"] == "guest")
        self.assertEqual(lan_to_wan["decision"], "allow_by_explicit_rules")
        self.assertEqual(lan_to_guest["decision"], "default_deny")
        self.assertEqual(lan_to_wan["rules"][0]["ports"], [80, 443])

    def test_existing_tables_and_hook_chains_are_reported(self):
        report = build_zone_dry_run(policy(), runner=self.runner)
        self.assertEqual(
            report["existing_objects"]["tables"],
            [{"family": "inet", "name": "filter"}, {"family": "ip", "name": "nat"}],
        )
        self.assertEqual(len(report["existing_objects"]["base_chains"]), 2)
        self.assertEqual(len(report["existing_objects"]["potential_interactions"]["forward"]), 1)
        self.assertEqual(len(report["existing_objects"]["potential_interactions"]["postrouting"]), 1)

    def test_management_access_is_explicitly_unknown(self):
        report = build_zone_dry_run(policy(), runner=self.runner)
        self.assertFalse(report["management_access"]["configured"])
        self.assertFalse(report["management_access"]["verified"])
        self.assertTrue(any("administrační" in item for item in report["warnings"]))

    def test_configured_management_path_is_reported_but_not_verified(self):
        p = policy()
        p["management_access"] = {
            "interface": "enp2s0", "source_network": "192.168.50.10/32",
            "protocol": "tcp", "port": 22,
        }
        report = build_zone_dry_run(p, runner=self.runner)
        self.assertTrue(report["management_access"]["configured"])
        self.assertFalse(report["management_access"]["verified"])
        self.assertEqual(report["management_access"]["policy"]["port"], 22)
        self.assertIn("INPUT", report["management_access"]["warning"])
        self.assertFalse(report["applied"])
        self.assertFalse(report["mutated"])

    def test_missing_management_interface_blocks_readiness(self):
        p = policy()
        p["management_access"] = {
            "interface": "enp9s0", "source_network": "192.168.50.10/32",
            "protocol": "tcp", "port": 22,
        }
        report = build_zone_dry_run(p, runner=self.runner)
        self.assertFalse(report["ready_for_manual_review"])
        self.assertIn("enp9s0", report["preflight"]["missing_interfaces"])

    def test_rollback_is_noop_because_dry_run_does_not_mutate(self):
        report = build_zone_dry_run(policy(), runner=self.runner)
        self.assertFalse(report["rollback"]["required_now"])
        self.assertEqual(report["rollback"]["objects_to_restore_now"], [])
        self.assertEqual(report["existing_objects"]["objects_modified_by_this_dry_run"], [])
        self.assertFalse(report["applied"])
        self.assertFalse(report["mutated"])

    def test_missing_interface_blocks_manual_readiness(self):
        runner = fake_runner(
            links=[{"ifname": "enp1s0"}, {"ifname": "enp2s0"}],
            ruleset={"nftables": []},
        )
        report = build_zone_dry_run(policy(), runner=runner)
        self.assertFalse(report["ready_for_manual_review"])
        self.assertIn("enp3s0", report["preflight"]["missing_interfaces"])

    def test_unknown_host_state_fails_closed(self):
        runner = fake_runner(links=[], ruleset={"nftables": []}, failure="nft")
        with self.assertRaises(FirewallZonesPreflightError):
            build_zone_dry_run(policy(), runner=runner)

    def test_only_read_only_commands_are_called(self):
        build_zone_dry_run(policy(), runner=self.runner)
        self.assertEqual(self.runner.calls, [
            ["ip", "-j", "link", "show"], ["nft", "-j", "list", "ruleset"]
        ])
        self.assertNotIn(["nft", "-f"], self.runner.calls)
        self.assertNotIn(["nft", "-c", "-f"], self.runner.calls)

    def test_invalid_policy_runs_no_system_commands(self):
        runner = fake_runner(links=[], ruleset={"nftables": []})
        invalid = policy()
        invalid["rules"][0]["from"] = "missing"
        with self.assertRaises(ValueError):
            build_zone_dry_run(invalid, runner=runner)
        self.assertEqual(runner.calls, [])


if __name__ == "__main__":
    unittest.main()
