import hashlib
import json
import os
import tempfile
import unittest
from unittest import mock

from lib.firewall_zones_ownership import OWNER_MARKER
from lib.firewall_zones_snapshot import (
    FirewallSnapshotError,
    build_firewall_snapshot,
    decode_snapshot,
    encode_snapshot,
    read_snapshot,
    write_snapshot,
)


def owned_ruleset():
    return {"nftables": [
        {"metainfo": {"version": "1.0.9", "release_name": "test"}},
        {"table": {"family": "inet", "name": "router_control_zones",
                   "comment": OWNER_MARKER}},
        {"chain": {"family": "inet", "table": "router_control_zones",
                   "name": "zone_forward"}},
        {"rule": {"family": "inet", "table": "router_control_zones",
                  "chain": "zone_forward", "expr": [{"drop": None}]}},
        {"table": {"family": "inet", "name": "filter"}},
        {"chain": {"family": "inet", "table": "filter", "name": "input"}},
    ]}


class FirewallSnapshotTests(unittest.TestCase):
    def test_absent_table_snapshot_contains_no_objects(self):
        snapshot = build_firewall_snapshot({"nftables": []}, transaction_id="tx-1")
        self.assertEqual(snapshot["prior_state"], "absent")
        self.assertEqual(snapshot["objects"], [])

    def test_owned_table_snapshot_contains_only_target_objects(self):
        snapshot = build_firewall_snapshot(owned_ruleset(), transaction_id="tx-2")
        self.assertEqual(snapshot["prior_state"], "owned")
        self.assertEqual(len(snapshot["objects"]), 3)
        self.assertTrue(all(
            next(iter(item.values())).get("table", "router_control_zones") == "router_control_zones"
            or "table" in item
            for item in snapshot["objects"]
        ))

    def test_foreign_or_unmarked_target_is_rejected(self):
        ruleset = {"nftables": [
            {"table": {"family": "inet", "name": "router_control_zones"}}
        ]}
        with self.assertRaises(FirewallSnapshotError):
            build_firewall_snapshot(ruleset)

    def test_invalid_ruleset_fails_closed(self):
        with self.assertRaises(FirewallSnapshotError):
            build_firewall_snapshot({"nftables": ["bad"]})

    def test_round_trip_and_checksum(self):
        snapshot = build_firewall_snapshot(owned_ruleset(), transaction_id="tx-3")
        encoded = encode_snapshot(snapshot)
        self.assertEqual(decode_snapshot(encoded), snapshot)

    def test_tampered_snapshot_is_rejected(self):
        snapshot = build_firewall_snapshot(owned_ruleset(), transaction_id="tx-4")
        envelope = json.loads(encode_snapshot(snapshot))
        envelope["snapshot"]["transaction_id"] = "tampered"
        with self.assertRaises(FirewallSnapshotError):
            decode_snapshot(json.dumps(envelope).encode())

    def test_wrong_digest_is_rejected(self):
        snapshot = build_firewall_snapshot(owned_ruleset(), transaction_id="tx-5")
        envelope = {"snapshot": snapshot, "sha256": "0" * 64}
        with self.assertRaises(FirewallSnapshotError):
            decode_snapshot(json.dumps(envelope).encode())

    def test_snapshot_cannot_contain_foreign_objects(self):
        snapshot = build_firewall_snapshot(owned_ruleset(), transaction_id="tx-6")
        snapshot["objects"].append({"chain": {
            "family": "inet", "table": "filter", "name": "input"
        }})
        with self.assertRaises(FirewallSnapshotError):
            encode_snapshot(snapshot)

    def test_write_and_read_secure_snapshot(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as directory:
            os.chmod(directory, 0o700)
            snapshot = build_firewall_snapshot({"nftables": []}, transaction_id="tx-7")
            with mock.patch("os.geteuid", return_value=uid):
                path = write_snapshot(directory, "tx-7.json", snapshot, expected_uid=uid)
                self.assertEqual(read_snapshot(directory, "tx-7.json", expected_uid=uid), snapshot)
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)

    def test_existing_snapshot_is_not_overwritten(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as directory:
            os.chmod(directory, 0o700)
            snapshot = build_firewall_snapshot({"nftables": []}, transaction_id="tx-8")
            with mock.patch("os.geteuid", return_value=uid):
                write_snapshot(directory, "tx-8.json", snapshot, expected_uid=uid)
                with self.assertRaises(FirewallSnapshotError):
                    write_snapshot(directory, "tx-8.json", snapshot, expected_uid=uid)

    def test_insecure_directory_is_rejected(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as directory:
            os.chmod(directory, 0o755)
            snapshot = build_firewall_snapshot({"nftables": []})
            with mock.patch("os.geteuid", return_value=uid):
                with self.assertRaises(FirewallSnapshotError):
                    write_snapshot(directory, "unsafe.json", snapshot, expected_uid=uid)

    def test_symlink_snapshot_is_rejected(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as directory:
            os.chmod(directory, 0o700)
            outside = os.path.join(directory, "outside")
            target = os.path.join(directory, "tx-link.json")
            with open(outside, "w", encoding="utf-8") as handle:
                handle.write("not a snapshot")
            os.chmod(outside, 0o600)
            os.symlink(outside, target)
            snapshot = build_firewall_snapshot({"nftables": []})
            with mock.patch("os.geteuid", return_value=uid):
                with self.assertRaises(FirewallSnapshotError):
                    read_snapshot(directory, "tx-link.json", expected_uid=uid)


if __name__ == "__main__":
    unittest.main()
