import json
import subprocess
import unittest
from unittest import mock

from lib.firewall_zones_fingerprint import (
    FirewallFingerprintError,
    fingerprint_owned_table,
    capture_nftables_ruleset,
)
from lib.firewall_zones_ownership import OWNER_MARKER


def ruleset():
    return {"nftables": [
        {"metainfo": {"version": "1.0.9"}},
        {"table": {"family": "inet", "name": "router_control_zones"}},
        {"chain": {"family": "inet", "table": "router_control_zones",
                   "name": "zone_forward"}},
        {"rule": {"family": "inet", "table": "router_control_zones",
                  "chain": "zone_forward", "comment": OWNER_MARKER,
                  "expr": [
                      {"match": {"left": {"ct": {"key": "state"}}, "op": "in",
                                 "right": ["established", "related"]}},
                      {"accept": None},
                  ]}},
        {"rule": {"family": "inet", "table": "router_control_zones",
                  "chain": "zone_forward", "expr": [{"drop": None}]}},
        {"table": {"family": "inet", "name": "filter"}},
        {"chain": {"family": "inet", "table": "filter", "name": "input"}},
    ]}


class FirewallFingerprintTests(unittest.TestCase):
    def test_capture_ruleset_uses_fixed_read_only_command(self):
        completed = subprocess.CompletedProcess(
            ["nft", "-j", "list", "ruleset"], 0, json.dumps(ruleset()), ""
        )
        runner = mock.Mock(return_value=completed)
        captured = capture_nftables_ruleset(runner=runner)
        self.assertEqual(captured, ruleset())
        runner.assert_called_once_with(
            ["nft", "-j", "list", "ruleset"],
            capture_output=True, text=True, check=False, timeout=10,
        )

    def test_capture_ruleset_rejects_duplicate_json_keys(self):
        completed = subprocess.CompletedProcess(
            ["nft", "-j", "list", "ruleset"], 0,
            '{"nftables":[],"nftables":[]}', "",
        )
        with self.assertRaises(FirewallFingerprintError):
            capture_nftables_ruleset(runner=mock.Mock(return_value=completed))

    def test_capture_ruleset_rejects_nonzero_exit(self):
        completed = subprocess.CompletedProcess(
            ["nft", "-j", "list", "ruleset"], 1, "", "permission denied"
        )
        with self.assertRaises(FirewallFingerprintError):
            capture_nftables_ruleset(runner=mock.Mock(return_value=completed))

    def test_capture_ruleset_rejects_invalid_top_level_shape(self):
        completed = subprocess.CompletedProcess(
            ["nft", "-j", "list", "ruleset"], 0, "[]", ""
        )
        with self.assertRaises(FirewallFingerprintError):
            capture_nftables_ruleset(runner=mock.Mock(return_value=completed))

    def test_fingerprint_is_stable(self):
        self.assertEqual(
            fingerprint_owned_table(ruleset()),
            fingerprint_owned_table(ruleset()),
        )

    def test_target_table_change_changes_fingerprint(self):
        changed = ruleset()
        changed["nftables"][4]["rule"]["expr"] = [{"accept": None}]
        self.assertNotEqual(
            fingerprint_owned_table(ruleset())["sha256"],
            fingerprint_owned_table(changed)["sha256"],
        )

    def test_unrelated_table_change_does_not_change_fingerprint(self):
        changed = ruleset()
        changed["nftables"][5]["table"]["comment"] = "external change"
        self.assertEqual(
            fingerprint_owned_table(ruleset())["sha256"],
            fingerprint_owned_table(changed)["sha256"],
        )

    def test_order_of_target_objects_is_part_of_fingerprint(self):
        changed = ruleset()
        changed["nftables"][2], changed["nftables"][3] = (
            changed["nftables"][3], changed["nftables"][2]
        )
        self.assertNotEqual(
            fingerprint_owned_table(ruleset())["sha256"],
            fingerprint_owned_table(changed)["sha256"],
        )

    def test_missing_or_foreign_marker_is_rejected(self):
        changed = ruleset()
        changed["nftables"][3]["rule"]["comment"] = "foreign"
        with self.assertRaises(FirewallFingerprintError):
            fingerprint_owned_table(changed)

    def test_absent_table_is_rejected(self):
        with self.assertRaises(FirewallFingerprintError):
            fingerprint_owned_table({"nftables": []})

    def test_unknown_target_object_is_rejected(self):
        changed = ruleset()
        changed["nftables"].append({
            "unknown_object": {
                "family": "inet", "table": "router_control_zones",
                "name": "future-object",
            }
        })
        with self.assertRaises(FirewallFingerprintError):
            fingerprint_owned_table(changed)

    def test_ambiguous_entry_is_rejected(self):
        changed = ruleset()
        changed["nftables"].append({
            "chain": {"family": "inet", "table": "router_control_zones"},
            "rule": {"family": "inet", "table": "router_control_zones"},
        })
        with self.assertRaises(FirewallFingerprintError):
            fingerprint_owned_table(changed)


if __name__ == "__main__":
    unittest.main()
