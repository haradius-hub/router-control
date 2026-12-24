import os
import tempfile
import unittest
from unittest import mock

from lib.firewall_watchdog_store import WatchdogJournalStoreError
from lib.firewall_transaction_lock import firewall_transaction_lock
from lib.firewall_transaction import (
    FirewallTransactionError,
    prepare_firewall_transaction,
    verify_prepared_transaction_live_state,
)
from lib.firewall_zones_fingerprint import (
    FirewallFingerprintError,
    fingerprint_owned_table,
)
from lib.firewall_zones_ownership import OWNER_MARKER

BOOT = "12345678-1234-5678-1234-567812345678"
TX = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"


class FirewallTransactionPreparationTests(unittest.TestCase):
    def _directories(self, root):
        snapshots = os.path.join(root, "snapshots")
        watchdog = os.path.join(root, "watchdog")
        os.mkdir(snapshots, 0o700)
        os.mkdir(watchdog, 0o700)
        return snapshots, watchdog

    def _prepare(self, snapshots, watchdog, uid, **kwargs):
        args = {
            "boot_id": BOOT,
            "now": 1000.0,
            "transaction_id": TX,
            "expected_uid": uid,
        }
        args.update(kwargs)
        with mock.patch("os.geteuid", return_value=uid):
            return prepare_firewall_transaction(
                {"nftables": []}, snapshots, watchdog, **args
            )

    def test_prepare_persists_matching_snapshot_and_prepared_journal(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as root:
            snapshots, watchdog = self._directories(root)
            result = self._prepare(snapshots, watchdog, uid)
            self.assertEqual(result["state"], "PREPARED")
            self.assertFalse(result["application_allowed"])
            self.assertFalse(result["watchdog_armed"])
            self.assertFalse(result["nftables_mutated"])
            self.assertTrue(result["snapshot_verified"])
            self.assertTrue(result["journal_verified"])
            self.assertTrue(os.path.isfile(os.path.join(snapshots, result["snapshot_id"])))
            self.assertTrue(os.path.isfile(os.path.join(watchdog, "active.json")))

    def test_boot_id_is_canonicalized_before_journal_write(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as root:
            snapshots, watchdog = self._directories(root)
            uppercase_boot = BOOT.upper()
            result = self._prepare(
                snapshots, watchdog, uid, boot_id=uppercase_boot
            )
            from lib.firewall_watchdog_store import read_watchdog_journal
            with mock.patch("os.geteuid", return_value=uid):
                journal = read_watchdog_journal(
                    watchdog, "active.json", expected_uid=uid
                )
            self.assertEqual(journal["boot_id"], BOOT)
            self.assertEqual(result["state"], "PREPARED")

    def test_existing_active_journal_blocks_preparation_without_overwrite(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as root:
            snapshots, watchdog = self._directories(root)
            path = os.path.join(watchdog, "active.json")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("do not overwrite")
            os.chmod(path, 0o600)
            with self.assertRaises(FirewallTransactionError):
                self._prepare(snapshots, watchdog, uid)
            with open(path, encoding="utf-8") as handle:
                self.assertEqual(handle.read(), "do not overwrite")

    def test_invalid_identity_time_and_window_fail_before_any_write(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as root:
            snapshots, watchdog = self._directories(root)
            invalid_cases = (
                {"boot_id": "not-a-uuid"},
                {"boot_id": 42},
                {"now": float("nan")},
                {"now": float("inf")},
                {"now": 10**10000},
                {"confirmation_window": 5},
                {"transaction_id": ""},
                {"transaction_id": "not-a-uuid"},
                {"transaction_id": 42},
            )
            for kwargs in invalid_cases:
                with self.subTest(kwargs=kwargs):
                    with self.assertRaises(FirewallTransactionError):
                        self._prepare(snapshots, watchdog, uid, **kwargs)
            self.assertEqual(os.listdir(snapshots), [])
            self.assertEqual(os.listdir(watchdog), [])

    def test_deadline_overflow_is_rejected_before_snapshot_write(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as root:
            snapshots, watchdog = self._directories(root)
            with self.assertRaises(FirewallTransactionError):
                self._prepare(
                    snapshots, watchdog, uid,
                    now=1.7976931348623157e308,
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
            self.assertEqual(os.listdir(watchdog), [".router-control-transaction.lock"])

    def test_journal_write_failure_leaves_snapshot_but_no_success(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as root:
            snapshots, watchdog = self._directories(root)
            with mock.patch(
                "lib.firewall_transaction._write_watchdog_journal_with_transaction_lock_held",
                side_effect=WatchdogJournalStoreError("simulated write failure"),
            ), mock.patch("os.geteuid", return_value=uid):
                with self.assertRaises(FirewallTransactionError):
                    prepare_firewall_transaction(
                        {"nftables": []}, snapshots, watchdog,
                        boot_id=BOOT, now=1000.0, transaction_id=TX,
                        expected_uid=uid,
                    )
            self.assertEqual(os.listdir(snapshots), [f"snapshot-{TX}.json"])
            self.assertEqual(os.listdir(watchdog), [".router-control-transaction.lock"])

    def test_snapshot_readback_mismatch_prevents_journal_creation(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as root:
            snapshots, watchdog = self._directories(root)
            with mock.patch(
                "lib.firewall_transaction.read_snapshot",
                return_value={"transaction_id": "different"},
            ), mock.patch("os.geteuid", return_value=uid):
                with self.assertRaises(FirewallTransactionError):
                    prepare_firewall_transaction(
                        {"nftables": []}, snapshots, watchdog,
                        boot_id=BOOT, now=1000.0, transaction_id=TX,
                        expected_uid=uid,
                    )
            self.assertEqual(os.listdir(watchdog), [".router-control-transaction.lock"])

    def test_journal_readback_mismatch_prevents_success(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as root:
            snapshots, watchdog = self._directories(root)
            with mock.patch(
                "lib.firewall_transaction.read_watchdog_journal",
                return_value={"transaction_id": "different"},
            ), mock.patch("os.geteuid", return_value=uid):
                with self.assertRaises(FirewallTransactionError):
                    prepare_firewall_transaction(
                        {"nftables": []}, snapshots, watchdog,
                        boot_id=BOOT, now=1000.0, transaction_id=TX,
                        expected_uid=uid,
                    )
            self.assertTrue(os.path.isfile(os.path.join(watchdog, "active.json")))

if __name__ == "__main__":
    unittest.main()


class PreparedTransactionLiveVerificationTests(unittest.TestCase):
    def _prepared_owned_transaction(self, root, uid):
        snapshots = os.path.join(root, "snapshots")
        watchdog = os.path.join(root, "watchdog")
        os.mkdir(snapshots, 0o700)
        os.mkdir(watchdog, 0o700)
        ruleset = {"nftables": [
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
        ]}
        with mock.patch("os.geteuid", return_value=uid):
            prepared = prepare_firewall_transaction(
                ruleset, snapshots, watchdog, boot_id=BOOT, now=1000.0,
                transaction_id=TX, expected_uid=uid,
            )
        return snapshots, watchdog, ruleset, prepared

    def test_live_capture_matches_prepared_snapshot_without_persisting_or_arming(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as root:
            snapshots, watchdog, ruleset, prepared = self._prepared_owned_transaction(root, uid)
            fingerprint = fingerprint_owned_table(ruleset)
            with mock.patch("os.geteuid", return_value=uid), mock.patch(
                "lib.firewall_transaction.capture_owned_table_fingerprint",
                return_value=fingerprint,
            ) as capture:
                result = verify_prepared_transaction_live_state(
                    snapshots, watchdog, transaction_id=TX, boot_id=BOOT,
                    expected_uid=uid,
                )
            capture.assert_called_once_with()
            self.assertTrue(result["live_state_matches_snapshot"])
            self.assertFalse(result["fingerprint_persisted"])
            self.assertFalse(result["post_apply_proof"])
            self.assertFalse(result["application_allowed"])
            self.assertFalse(result["watchdog_armed"])
            self.assertFalse(result["nftables_mutated"])
            self.assertEqual(result["snapshot_id"], prepared["snapshot_id"])

    def test_changed_live_table_blocks_verification(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as root:
            snapshots, watchdog, ruleset, _ = self._prepared_owned_transaction(root, uid)
            changed = dict(fingerprint_owned_table(ruleset))
            changed["sha256"] = "f" * 64
            with mock.patch("os.geteuid", return_value=uid), mock.patch(
                "lib.firewall_transaction.capture_owned_table_fingerprint",
                return_value=changed,
            ):
                with self.assertRaises(FirewallTransactionError):
                    verify_prepared_transaction_live_state(
                        snapshots, watchdog, transaction_id=TX, boot_id=BOOT,
                        expected_uid=uid,
                    )

    def test_capture_failure_blocks_verification(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as root:
            snapshots, watchdog, _, _ = self._prepared_owned_transaction(root, uid)
            with mock.patch("os.geteuid", return_value=uid), mock.patch(
                "lib.firewall_transaction.capture_owned_table_fingerprint",
                side_effect=FirewallFingerprintError("simulated nft failure"),
            ):
                with self.assertRaises(FirewallTransactionError):
                    verify_prepared_transaction_live_state(
                        snapshots, watchdog, transaction_id=TX, boot_id=BOOT,
                        expected_uid=uid,
                    )

    def test_wrong_transaction_and_boot_are_rejected(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as root:
            snapshots, watchdog, ruleset, _ = self._prepared_owned_transaction(root, uid)
            with mock.patch("os.geteuid", return_value=uid), mock.patch(
                "lib.firewall_transaction.capture_owned_table_fingerprint",
                return_value=fingerprint_owned_table(ruleset),
            ):
                with self.assertRaises(FirewallTransactionError):
                    verify_prepared_transaction_live_state(
                        snapshots, watchdog, transaction_id="bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
                        boot_id=BOOT, expected_uid=uid,
                    )
                with self.assertRaises(FirewallTransactionError):
                    verify_prepared_transaction_live_state(
                        snapshots, watchdog, transaction_id=TX,
                        boot_id="87654321-4321-8765-4321-876543218765",
                        expected_uid=uid,
                    )


class FirewallTransactionLockIntegrationTests(unittest.TestCase):
    def _directories(self, root):
        snapshots = os.path.join(root, "snapshots")
        watchdog = os.path.join(root, "watchdog")
        os.mkdir(snapshots, 0o700)
        os.mkdir(watchdog, 0o700)
        return snapshots, watchdog

    def _prepared_owned_transaction(self, root, uid):
        snapshots, watchdog = self._directories(root)
        ruleset = {"nftables": [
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
        ]}
        with mock.patch("os.geteuid", return_value=uid):
            prepare_firewall_transaction(
                ruleset, snapshots, watchdog, boot_id=BOOT, now=1000.0,
                transaction_id=TX, expected_uid=uid,
            )
        return snapshots, watchdog, ruleset

    def test_prepare_refuses_to_write_when_transaction_lock_is_held(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as root:
            snapshots, watchdog = self._directories(root)
            with mock.patch("os.geteuid", return_value=uid):
                with firewall_transaction_lock(watchdog, expected_uid=uid):
                    with self.assertRaises(FirewallTransactionError):
                        prepare_firewall_transaction(
                            {"nftables": []}, snapshots, watchdog,
                            boot_id=BOOT, now=1000.0, transaction_id=TX,
                            expected_uid=uid,
                        )
            self.assertEqual(os.listdir(snapshots), [])
            self.assertFalse(os.path.exists(os.path.join(watchdog, "active.json")))

    def test_live_verification_refuses_to_capture_when_transaction_lock_is_held(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as root:
            snapshots, watchdog, _ = self._prepared_owned_transaction(root, uid)
            with mock.patch("os.geteuid", return_value=uid):
                with firewall_transaction_lock(watchdog, expected_uid=uid):
                    with mock.patch(
                        "lib.firewall_transaction.capture_owned_table_fingerprint"
                    ) as capture:
                        with self.assertRaises(FirewallTransactionError):
                            verify_prepared_transaction_live_state(
                                snapshots, watchdog, transaction_id=TX,
                                boot_id=BOOT, expected_uid=uid,
                            )
                        capture.assert_not_called()

    def test_prepare_and_live_verification_share_one_lock_file(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as root:
            snapshots, watchdog, _ = self._prepared_owned_transaction(root, uid)
            lock_path = os.path.join(
                watchdog, ".router-control-transaction.lock"
            )
            self.assertTrue(os.path.isfile(lock_path))
            self.assertEqual(os.stat(lock_path).st_mode & 0o777, 0o600)
