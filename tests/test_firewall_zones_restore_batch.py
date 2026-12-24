import unittest

from lib.firewall_zones_ownership import OWNER_MARKER
from lib.firewall_zones_restore_batch import (
    FirewallRestoreBatchError,
    build_atomic_restore_batch,
)


def snapshot():
    return {
        "schema": 1,
        "transaction_id": "tx-001",
        "captured_at": "1000",
        "family": "inet",
        "table": "router_control_zones",
        "prior_state": "owned",
        "objects": [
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
                      "chain": "zone_forward",
                      "expr": [
                          {"match": {"left": {"ct": {"key": "state"}}, "op": "in",
                                     "right": "invalid"}},
                          {"drop": None},
                      ]}},
            {"rule": {"family": "inet", "table": "router_control_zones",
                      "chain": "zone_forward",
                      "expr": [
                          {"match": {"left": {"meta": {"key": "iifname"}},
                                     "op": "==", "right": "lan0"}},
                          {"match": {"left": {"meta": {"key": "oifname"}},
                                     "op": "==", "right": "wan0"}},
                          {"match": {"left": {"payload": {"protocol": "tcp", "field": "dport"}},
                                     "op": "==", "right": {"set": [80, 443]}}},
                          {"accept": None},
                      ], "comment": 'web access'}},
            {"rule": {"family": "inet", "table": "router_control_zones",
                      "chain": "zone_forward",
                      "expr": [
                          {"match": {"left": {"meta": {"key": "iifname"}},
                                     "op": "==", "right": "lan0"}},
                          {"match": {"left": {"meta": {"key": "oifname"}},
                                     "op": "==", "right": "wan0"}},
                          {"match": {"left": {"meta": {"key": "l4proto"}},
                                     "op": "==", "right": 1}},
                          {"accept": None},
                      ]}},
            {"rule": {"family": "inet", "table": "router_control_zones",
                      "chain": "zone_forward", "expr": [{"drop": None}]}},
        ],
    }


class FirewallRestoreBatchTests(unittest.TestCase):
    def test_batch_is_scoped_and_recreates_table_atomically(self):
        batch = build_atomic_restore_batch(snapshot())
        self.assertTrue(batch.startswith(
            "delete table inet router_control_zones\n"
            "add table inet router_control_zones\n"
            "add chain inet router_control_zones zone_forward\n"
        ))
        self.assertIn('comment "router-control;owner=router-control;schema=1"', batch)
        self.assertIn("tcp dport { 80, 443 } accept comment \"web access\"", batch)
        self.assertIn("meta l4proto icmp accept", batch)
        self.assertTrue(batch.endswith("add rule inet router_control_zones zone_forward drop\n"))
        self.assertNotIn("flush ruleset", batch)
        self.assertNotIn("delete table inet filter", batch)

    def test_invalid_snapshot_is_rejected(self):
        data = snapshot()
        data["objects"][-1]["rule"]["expr"] = [{"accept": None}]
        with self.assertRaises(FirewallRestoreBatchError):
            build_atomic_restore_batch(data)

    def test_no_shell_or_command_execution_interface_is_exposed(self):
        batch = build_atomic_restore_batch(snapshot())
        self.assertNotIn(";", batch.splitlines()[0])
        self.assertTrue(all(line.startswith(("delete table ", "add table ", "add chain ", "add rule "))
                            for line in batch.splitlines()))


if __name__ == "__main__":
    unittest.main()
