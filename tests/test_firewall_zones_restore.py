import json
import unittest

from lib.firewall_zones_ownership import OWNER_MARKER
from lib.firewall_zones_restore import (
    FirewallRestoreFormatError,
    canonicalize_restorable_snapshot,
)


def match(left, op, right):
    return {"match": {"left": left, "op": op, "right": right}}


def snapshot():
    objects = [
        {"table": {
            "family": "inet", "name": "router_control_zones",
            "handle": 7,
        }},
        {"chain": {
            "family": "inet", "table": "router_control_zones",
            "name": "zone_forward", "handle": 8,
        }},
        {"rule": {
            "family": "inet", "table": "router_control_zones",
            "chain": "zone_forward", "handle": 9, "comment": OWNER_MARKER,
            "expr": [
                match({"ct": {"key": "state"}}, "in", ["established", "related"]),
                {"accept": None},
            ],
        }},
        {"rule": {
            "family": "inet", "table": "router_control_zones",
            "chain": "zone_forward", "handle": 10,
            "expr": [
                match({"ct": {"key": "state"}}, "in", "invalid"),
                {"drop": None},
            ],
        }},
        {"rule": {
            "family": "inet", "table": "router_control_zones",
            "chain": "zone_forward", "handle": 11,
            "expr": [
                match({"meta": {"key": "iifname"}}, "==", "enp1s0"),
                match({"meta": {"key": "oifname"}}, "==", "enp2s0"),
                {"accept": None},
            ],
            "comment": "LAN to WAN",
        }},
        {"rule": {
            "family": "inet", "table": "router_control_zones",
            "chain": "zone_forward", "handle": 12,
            "expr": [
                match({"meta": {"key": "iifname"}}, "==", "enp1s0"),
                match({"meta": {"key": "oifname"}}, "==", "enp2s0"),
                match({"payload": {"protocol": "tcp", "field": "dport"}}, "==", {"set": [80, 443]}),
                {"accept": None},
            ],
        }},
        {"rule": {
            "family": "inet", "table": "router_control_zones",
            "chain": "zone_forward", "handle": 13,
            "expr": [
                match({"meta": {"key": "iifname"}}, "==", "enp1s0"),
                match({"meta": {"key": "oifname"}}, "==", "enp2s0"),
                match({"meta": {"key": "l4proto"}}, "==", "icmp"),
                {"accept": None},
            ],
        }},
        {"rule": {
            "family": "inet", "table": "router_control_zones",
            "chain": "zone_forward", "handle": 14,
            "expr": [{"drop": None}],
        }},
    ]
    return {
        "schema": 1,
        "transaction_id": "tx-001",
        "captured_at": "",
        "family": "inet",
        "table": "router_control_zones",
        "prior_state": "owned",
        "objects": objects,
    }


class FirewallZonesRestoreAllowlistTests(unittest.TestCase):
    def test_supported_generated_expression_subset_is_canonicalized(self):
        encoded = canonicalize_restorable_snapshot(snapshot())
        decoded = json.loads(encoded)
        self.assertEqual(decoded["owner_marker"], OWNER_MARKER)
        self.assertEqual(len(decoded["objects"]), 8)
        self.assertNotIn("handle", decoded["objects"][0]["table"])
        self.assertNotIn("handle", decoded["objects"][1]["chain"])
        self.assertNotIn("handle", decoded["objects"][2]["rule"])

    def test_canonicalization_is_deterministic(self):
        source = snapshot()
        self.assertEqual(
            canonicalize_restorable_snapshot(source),
            canonicalize_restorable_snapshot(source),
        )

    def test_legacy_wrapped_conntrack_set_is_rejected(self):
        source = snapshot()
        source["objects"][2]["rule"]["expr"][0]["match"]["right"] = {
            "set": ["established", "related"]
        }
        with self.assertRaises(FirewallRestoreFormatError):
            canonicalize_restorable_snapshot(source)

    def test_unknown_object_type_is_rejected(self):
        source = snapshot()
        source["objects"].insert(2, {"counter": {
            "family": "inet", "table": "router_control_zones", "name": "x"
        }})
        with self.assertRaises(FirewallRestoreFormatError):
            canonicalize_restorable_snapshot(source)

    def test_unknown_rule_expression_is_rejected(self):
        source = snapshot()
        source["objects"][4]["rule"]["expr"][2:2] = [{"log": None}]
        with self.assertRaises(FirewallRestoreFormatError):
            canonicalize_restorable_snapshot(source)

    def test_invalid_interface_name_is_rejected(self):
        source = snapshot()
        source["objects"][4]["rule"]["expr"][0]["match"]["right"] = "bad interface"
        with self.assertRaises(FirewallRestoreFormatError):
            canonicalize_restorable_snapshot(source)

    def test_boolean_port_is_not_accepted_as_integer(self):
        source = snapshot()
        source["objects"][5]["rule"]["expr"][2]["match"]["right"] = {"set": [True]}
        with self.assertRaises(FirewallRestoreFormatError):
            canonicalize_restorable_snapshot(source)

    def test_duplicate_ports_are_rejected(self):
        source = snapshot()
        source["objects"][5]["rule"]["expr"][2]["match"]["right"] = {"set": [443, 443]}
        with self.assertRaises(FirewallRestoreFormatError):
            canonicalize_restorable_snapshot(source)

    def test_direct_port_list_is_rejected(self):
        source = snapshot()
        source["objects"][5]["rule"]["expr"][2]["match"]["right"] = [80, 443]
        with self.assertRaises(FirewallRestoreFormatError):
            canonicalize_restorable_snapshot(source)

    def test_transport_l4proto_match_is_supported(self):
        source = snapshot()
        source["objects"][4]["rule"]["expr"].insert(
            2, match({"meta": {"key": "l4proto"}}, "==", "tcp")
        )
        self.assertTrue(canonicalize_restorable_snapshot(source))

    def test_numeric_icmp_l4proto_values_from_nftables_json_are_supported(self):
        for protocol_number in (1, 58):
            with self.subTest(protocol_number=protocol_number):
                source = snapshot()
                source["objects"][4]["rule"]["expr"].insert(
                    2, match({"meta": {"key": "l4proto"}}, "==", protocol_number)
                )
                self.assertTrue(canonicalize_restorable_snapshot(source))

    def test_unrendered_numeric_l4proto_values_are_rejected(self):
        for protocol_number in (6, 17, 132, 255):
            with self.subTest(protocol_number=protocol_number):
                source = snapshot()
                source["objects"][4]["rule"]["expr"].insert(
                    2, match({"meta": {"key": "l4proto"}}, "==", protocol_number)
                )
                with self.assertRaises(FirewallRestoreFormatError):
                    canonicalize_restorable_snapshot(source)

    def test_tcp_and_udp_protocol_only_matches_are_supported(self):
        for protocol in ("tcp", "udp"):
            with self.subTest(protocol=protocol):
                source = snapshot()
                source["objects"].insert(6, {"rule": {
                    "family": "inet", "table": "router_control_zones",
                    "chain": "zone_forward",
                    "expr": [
                        match({"meta": {"key": "iifname"}}, "==", "enp1s0"),
                        match({"meta": {"key": "oifname"}}, "==", "enp2s0"),
                        match({"meta": {"key": "l4proto"}}, "==", protocol),
                        {"accept": None},
                    ],
                }})
                self.assertTrue(canonicalize_restorable_snapshot(source))

    def test_icmpv6_protocol_match_is_supported(self):
        source = snapshot()
        source["objects"].insert(6, {"rule": {
            "family": "inet", "table": "router_control_zones",
            "chain": "zone_forward",
            "expr": [
                match({"meta": {"key": "iifname"}}, "==", "enp1s0"),
                match({"meta": {"key": "oifname"}}, "==", "enp2s0"),
                match({"meta": {"key": "l4proto"}}, "==", "ipv6-icmp"),
                {"accept": None},
            ],
        }})
        self.assertTrue(canonicalize_restorable_snapshot(source))

    def test_terminal_drop_comment_is_preserved(self):
        source = snapshot()
        source["objects"][-1]["rule"]["comment"] = "default deny"
        decoded = json.loads(canonicalize_restorable_snapshot(source))
        self.assertEqual(decoded["objects"][-1]["rule"]["comment"], "default deny")

    def test_rule_order_is_preserved(self):
        source = snapshot()
        first = source["objects"][4]
        second = source["objects"][5]
        source["objects"][4], source["objects"][5] = second, first
        decoded = json.loads(canonicalize_restorable_snapshot(source))
        rules = [item["rule"] for item in decoded["objects"] if "rule" in item]
        self.assertEqual(rules[2]["expr"][2]["match"]["right"], {"set": [80, 443]})
        self.assertEqual(rules[3].get("comment"), "LAN to WAN")

    def test_hooked_chain_is_rejected(self):
        source = snapshot()
        source["objects"][1]["chain"]["hook"] = "forward"
        with self.assertRaises(FirewallRestoreFormatError):
            canonicalize_restorable_snapshot(source)

    def test_unhashable_l4_protocol_value_is_rejected_cleanly(self):
        source = snapshot()
        source["objects"][6]["rule"]["expr"][2]["match"]["right"] = ["icmp"]
        with self.assertRaises(FirewallRestoreFormatError):
            canonicalize_restorable_snapshot(source)

    def test_duplicate_conntrack_baseline_rule_is_rejected(self):
        source = snapshot()
        duplicate = dict(source["objects"][2])
        source["objects"].insert(3, duplicate)
        with self.assertRaises(FirewallRestoreFormatError):
            canonicalize_restorable_snapshot(source)

    def test_same_input_and_output_interface_is_rejected(self):
        source = snapshot()
        source["objects"][4]["rule"]["expr"][1]["match"]["right"] = "enp1s0"
        with self.assertRaises(FirewallRestoreFormatError):
            canonicalize_restorable_snapshot(source)

    def test_foreign_table_marker_is_rejected(self):
        source = snapshot()
        source["objects"][2]["rule"]["comment"] = "foreign"
        with self.assertRaises(FirewallRestoreFormatError):
            canonicalize_restorable_snapshot(source)

    def test_non_terminal_unconditional_drop_is_rejected(self):
        source = snapshot()
        source["objects"].insert(4, {"rule": {
            "family": "inet",
            "table": "router_control_zones",
            "chain": "zone_forward",
            "expr": [{"drop": None}],
        }})
        with self.assertRaises(FirewallRestoreFormatError):
            canonicalize_restorable_snapshot(source)

    def test_absent_prior_state_is_not_restorable_snapshot(self):
        source = snapshot()
        source["prior_state"] = "absent"
        with self.assertRaises(FirewallRestoreFormatError):
            canonicalize_restorable_snapshot(source)


if __name__ == "__main__":
    unittest.main()
