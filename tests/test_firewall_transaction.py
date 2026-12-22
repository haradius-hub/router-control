import os
import tempfile
import unittest
from unittest import mock

from lib.firewall_transaction import (
    FirewallTransactionError,
    prepare_firewall_transaction,
)

BOOT = "12345678-1234-5678-1234-567812345678"
TX = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"


class FirewallTransactionPreparationTests(unittest.TestCase):
    def _directories(self, root):
        snapshots = os.path.join(root, "snapshots")
        watchdog = os.path.join(root, "watchdog")
        os.mkdir(snapshots, 0o700)
        os.mkdir(watchdog, 0o700)
        return snapshots, watchdog

    def test_prepare_persists_matching_snapshot_and_prepared_journal(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as root:
            snapshots, watchdog = self._directories(root)
            with mock.patch("os.geteuid", return_value=uid):
                result = prepare_firewall_transaction(
                    {"nftables": []}, snapshots, watchdog,
                    boot_id=BOOT, now=1000.0, transaction_id=TX,
                    expected_uid=uid,
                )
            self.assertEqual(result["state"], "PREPARED")
            self.assertFalse(result["application_allowed"])
            self.assertFalse(result["watchdog_armed"])
            self.assertFalse(result["nftables_mutated"])
            self.assertTrue(result["snapshot_verified"])
            self.assertTrue(result["journal_verified"])
            self.assertTrue(os.path.isfile(os.path.join(snapshots, result["snapshot_id"])))
            self.assertTrue(os.path.isfile(os.path.join(watchdog, "active.json")))

    def test_existing_active_journal_blocks_preparation(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as root:
            snapshots, watchdog = self._directories(root)
            with open(os.path.join(watchdog, "active.json"), "w", encoding="utf-8") as f:
                f.write("do not overwrite")
            os.chmod(os.path.join(watchdog, "active.json"), 0o600)
            with mock.patch("os.geteuid", return_value=uid):
                with self.assertRaises(FirewallTransactionError):
                    prepare_firewall_transaction(
                        {"nftables": []}, snapshots, watchdog,
                        boot_id=BOOT, now=1000.0, transaction_id=TX,
                        expected_uid=uid,
                    )
            # A snapshot may remain as an orphan; no journal is overwritten.
            with open(os.path.join(watchdog, "active.json"), encoding="utf-8") as f:
                self.assertEqual(f.read(), "do not overwrite")

    def test_invalid_boot_id_or_time_window_blocks_preparation(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as root:
            snapshots, watchdog = self._directories(root)
            with mock.patch("os.geteuid", return_value=uid):
                for kwargs in (
                    {"boot_id": "not-a-uuid", "now": 1000.0},
                    {"boot_id": BOOT, "now": float("nan")},
                    {"boot_id": BOOT, "now": 1000.0, "confirmation_window": 5},
                ):
                    with self.subTest(kwargs=kwargs):
                        with self.assertRaises(FirewallTransactionError):
                            prepare_firewall_transaction(
                                {"nftables": []}, snapshots, watchdog,
                                transaction_id=TX, expected_uid=uid, **kwargs,
                            )
            self.assertEqual(os.listdir(snapshots), [])
            self.assertEqual(os.listdir(watchdog), [])

    def test_unowned_nftables_table_blocks_preparation(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as root:
            snapshots, watchdog = self._directories(root)
            ruleset = {"nftables": [{"table": {
                "family": "inet", "name": "router_control_zones",
                "comment": "not-router-control",
            }}]}
            with mock.patch("os.geteuid", return_value=uid):
                with self.assertRaises(FirewallTransactionError):
                    prepare_firewall_transaction(
                        ruleset, snapshots, watchdog, boot_id=BOOT,
                        now=1000.0, transaction_id=TX, expected_uid=uid,
                    )
            self.assertEqual(os.listdir(snapshots), [])
            self.assertEqual(os.listdir(watchdog), [])


if __name__ == "__main__":
    unittest.main()
