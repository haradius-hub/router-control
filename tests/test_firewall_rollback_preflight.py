import os
import tempfile
import unittest
from unittest import mock

from lib.firewall_transaction_lock import firewall_transaction_lock
from lib.firewall_watchdog_store import (
    _update_watchdog_journal_with_transaction_lock_held,
    read_watchdog_journal,
    write_watchdog_journal,
)
from lib.firewall_zones_snapshot import write_snapshot
from lib.firewall_zones_ownership import OWNER_MARKER
from lib.firewall_zones_fingerprint import fingerprint_owned_table
from lib.firewall_rollback_preflight import (
    FirewallRollbackPreflightError,
    _read_current_boot_id,
    verify_firewall_rollback_preflight,
)
from lib.firewall_nft_batch_check import FirewallNftCheckError

BOOT = "12345678-1234-5678-1234-567812345678"
TX = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
SNAPSHOT_ID = f"snapshot-{TX}.json"


def live_ruleset():
    return {"nftables": [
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
    ]}


def evidence():
    live = fingerprint_owned_table(live_ruleset())
    return {
        **{key: live[key] for key in ("schema", "family", "table", "sha256", "object_count")},
        "transaction_id": TX, "snapshot_id": SNAPSHOT_ID,
        "boot_id": BOOT, "journal_schema": 2,
    }


def snapshot(prior_state="absent"):
    objects = []
    if prior_state == "owned":
        objects = [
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
                      "chain": "zone_forward", "expr": [
                          {"match": {"left": {"ct": {"key": "state"}}, "op": "in",
                                     "right": "invalid"}},
                          {"drop": None},
                      ]}},
            {"rule": {"family": "inet", "table": "router_control_zones",
                      "chain": "zone_forward", "expr": [{"drop": None}]}},
        ]
    return {
        "schema": 1, "transaction_id": TX, "captured_at": "1000.0",
        "family": "inet", "table": "router_control_zones",
        "prior_state": prior_state, "objects": objects,
    }


def journal(**overrides):
    record = {
        "schema": 2, "transaction_id": TX, "state": "ROLLBACK_REQUIRED",
        "snapshot_id": SNAPSHOT_ID, "boot_id": BOOT,
        "created_at": 1000.0, "deadline_at": 1120.0,
        "last_transition_at": 1120.0, "reason": "deadline_expired",
        "fingerprint_evidence": evidence(),
    }
    record.update(overrides)
    return record


class FirewallRollbackPreflightTests(unittest.TestCase):
    def test_current_boot_id_reader_accepts_canonical_kernel_value(self):
        with tempfile.TemporaryDirectory() as root:
            path = os.path.join(root, "boot_id")
            with open(path, "w", encoding="ascii") as handle:
                handle.write(BOOT + "\n")
            self.assertEqual(_read_current_boot_id(path), BOOT)

    def test_current_boot_id_reader_rejects_invalid_value(self):
        with tempfile.TemporaryDirectory() as root:
            path = os.path.join(root, "boot_id")
            with open(path, "w", encoding="ascii") as handle:
                handle.write("not-a-uuid\n")
            with self.assertRaises(FirewallRollbackPreflightError):
                _read_current_boot_id(path)

    def _setup(self, root, uid, journal_overrides=None, prior_state="absent"):
        snapshots = os.path.join(root, "snapshots")
        watchdog = os.path.join(root, "watchdog")
        os.mkdir(snapshots, 0o700)
        os.mkdir(watchdog, 0o700)
        with mock.patch("os.geteuid", return_value=uid):
            write_snapshot(
                snapshots, SNAPSHOT_ID, snapshot(prior_state), expected_uid=uid
            )
            # Public creation is PREPARED-only. Simulate the real locked
            # lifecycle to reach the state requested by each preflight test.
            write_watchdog_journal(
                watchdog, "active.json",
                journal(
                    state="PREPARED", reason="prepared",
                    last_transition_at=1000.0, fingerprint_evidence=None,
                ),
                expected_uid=uid,
            )
            target_state = (journal_overrides or {}).get(
                "state", "ROLLBACK_REQUIRED"
            )
            target_reason = (journal_overrides or {}).get(
                "reason", "deadline_expired"
            )
            rollback_transition_time = (journal_overrides or {}).get(
                "transition_time", 1121.0
            )
            fingerprint = {
                **{key: evidence()[key] for key in (
                    "schema", "family", "table", "sha256", "object_count"
                )},
                "application_allowed": False,
                "nftables_mutated": False,
            }
            if target_state != "PREPARED":
                with firewall_transaction_lock(watchdog, expected_uid=uid):
                    _update_watchdog_journal_with_transaction_lock_held(
                        watchdog, "active.json",
                        expected_transaction_id=TX,
                        expected_state="PREPARED", new_state="ARMED",
                        reason="armed", now=1001.0,
                        fingerprint=fingerprint, expected_uid=uid,
                    )
                    if target_state == "ARMED":
                        pass
                    elif target_state == "COMMITTED":
                        _update_watchdog_journal_with_transaction_lock_held(
                            watchdog, "active.json",
                            expected_transaction_id=TX,
                            expected_state="ARMED", new_state="COMMITTED",
                            reason="confirmed", now=1002.0,
                            expected_uid=uid,
                        )
                    else:
                        _update_watchdog_journal_with_transaction_lock_held(
                            watchdog, "active.json",
                            expected_transaction_id=TX, expected_state="ARMED",
                            new_state="ROLLBACK_REQUIRED", reason=target_reason,
                            now=rollback_transition_time, expected_uid=uid,
                        )
                        if target_state == "ROLLING_BACK":
                            _update_watchdog_journal_with_transaction_lock_held(
                                watchdog, "active.json",
                                expected_transaction_id=TX,
                                expected_state="ROLLBACK_REQUIRED",
                                new_state="ROLLING_BACK",
                                reason="rollback_started", now=rollback_transition_time + 1.0,
                                expected_uid=uid,
                            )
        return snapshots, watchdog

    def test_absent_prior_state_returns_read_only_removal_plan(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as root:
            snapshots, watchdog = self._setup(root, uid)
            with mock.patch("os.geteuid", return_value=uid):
                before = read_watchdog_journal(
                    watchdog, "active.json", expected_uid=uid
                )
            with mock.patch("os.geteuid", return_value=uid), mock.patch(
                "lib.firewall_rollback_preflight._read_current_boot_id",
                return_value=BOOT,
            ), mock.patch(
                "lib.firewall_rollback_preflight._read_current_time",
                return_value=1121.0,
            ), mock.patch(
                "lib.firewall_rollback_preflight.capture_nftables_ruleset",
                return_value=live_ruleset(),
            ) as capture, mock.patch(
                "lib.firewall_rollback_preflight.check_rollback_batch",
                return_value={"checked": True, "applied": False, "mutated": False, "command": ["nft", "-c", "-f", "-"]},
            ) as batch_check:
                result = verify_firewall_rollback_preflight(
                    snapshots, watchdog, transaction_id=TX, expected_uid=uid,
                )
            capture.assert_called_once_with()
            batch_check.assert_called_once_with(
                "delete table inet router_control_zones\n"
            )
            self.assertTrue(result["batch_check_verified"])
            self.assertTrue(result["rollback_preflight_verified"])
            self.assertFalse(result["rollback_worker_ready"])
            self.assertEqual(result["next_step"], "design_mutating_worker_after_security_review")
            self.assertTrue(result["journal_verified"])
            self.assertTrue(result["snapshot_verified"])
            self.assertTrue(result["fingerprint_verified"])
            self.assertEqual(result["restore_plan"]["operation"], "remove_exact_owned_table")
            self.assertEqual(
                result["restore_plan"]["nftables_batch"],
                "delete table inet router_control_zones\n",
            )
            self.assertFalse(result["rollback_allowed"])
            self.assertFalse(result["application_allowed"])
            self.assertFalse(result["nftables_mutated"])
            self.assertFalse(result["journal_changed"])
            with mock.patch("os.geteuid", return_value=uid):
                after = read_watchdog_journal(
                    watchdog, "active.json", expected_uid=uid
                )
            self.assertEqual(after, before)
            self.assertFalse(result["restore_plan"]["application_allowed"])
            self.assertFalse(result["restore_plan"]["rollback_allowed"])

    def test_owned_prior_state_returns_scoped_atomic_batch_without_applying(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as root:
            snapshots, watchdog = self._setup(root, uid, prior_state="owned")
            with mock.patch("os.geteuid", return_value=uid), mock.patch(
                "lib.firewall_rollback_preflight._read_current_boot_id",
                return_value=BOOT,
            ), mock.patch(
                "lib.firewall_rollback_preflight._read_current_time",
                return_value=1121.0,
            ), mock.patch(
                "lib.firewall_rollback_preflight.capture_nftables_ruleset",
                return_value=live_ruleset(),
            ), mock.patch(
                "lib.firewall_rollback_preflight.check_rollback_batch",
                return_value={"checked": True, "applied": False, "mutated": False, "command": ["nft", "-c", "-f", "-"]},
            ) as batch_check:
                result = verify_firewall_rollback_preflight(
                    snapshots, watchdog, transaction_id=TX, expected_uid=uid,
                )
            plan = result["restore_plan"]
            batch_check.assert_called_once_with(plan["nftables_batch"])
            self.assertEqual(plan["operation"], "restore_exact_owned_table")
            self.assertIn("delete table inet router_control_zones", plan["nftables_batch"])
            self.assertIn("add table inet router_control_zones", plan["nftables_batch"])
            self.assertNotIn("flush ruleset", plan["nftables_batch"])
            self.assertNotIn("inet filter", plan["nftables_batch"])
            self.assertFalse(plan["application_allowed"])
            self.assertFalse(plan["rollback_allowed"])
            self.assertTrue(result["batch_check_verified"])
            self.assertFalse(result["rollback_worker_ready"])
            self.assertFalse(result["nftables_mutated"])

    def test_changed_live_fingerprint_is_rejected(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as root:
            snapshots, watchdog = self._setup(root, uid)
            changed = live_ruleset()
            changed["nftables"][3]["rule"]["expr"] = [{"accept": None}]
            with mock.patch("os.geteuid", return_value=uid), mock.patch(
                "lib.firewall_rollback_preflight._read_current_boot_id",
                return_value=BOOT,
            ), mock.patch(
                "lib.firewall_rollback_preflight._read_current_time",
                return_value=1121.0,
            ), mock.patch(
                "lib.firewall_rollback_preflight.capture_nftables_ruleset",
                return_value=changed,
            ):
                with self.assertRaises(FirewallRollbackPreflightError):
                    verify_firewall_rollback_preflight(
                        snapshots, watchdog, transaction_id=TX, expected_uid=uid,
                    )

    def test_malformed_batch_check_result_fails_closed(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as root:
            snapshots, watchdog = self._setup(root, uid)
            with mock.patch("os.geteuid", return_value=uid), mock.patch(
                "lib.firewall_rollback_preflight._read_current_boot_id",
                return_value=BOOT,
            ), mock.patch(
                "lib.firewall_rollback_preflight._read_current_time",
                return_value=1121.0,
            ), mock.patch(
                "lib.firewall_rollback_preflight.capture_nftables_ruleset",
                return_value=live_ruleset(),
            ), mock.patch(
                "lib.firewall_rollback_preflight.check_rollback_batch",
                return_value={"checked": True, "applied": False, "mutated": False},
            ):
                with self.assertRaises(FirewallRollbackPreflightError):
                    verify_firewall_rollback_preflight(
                        snapshots, watchdog, transaction_id=TX, expected_uid=uid,
                    )

    def test_batch_check_failure_fails_closed(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as root:
            snapshots, watchdog = self._setup(root, uid)
            with mock.patch("os.geteuid", return_value=uid), mock.patch(
                "lib.firewall_rollback_preflight._read_current_boot_id",
                return_value=BOOT,
            ), mock.patch(
                "lib.firewall_rollback_preflight._read_current_time",
                return_value=1121.0,
            ), mock.patch(
                "lib.firewall_rollback_preflight.capture_nftables_ruleset",
                return_value=live_ruleset(),
            ), mock.patch(
                "lib.firewall_rollback_preflight.check_rollback_batch",
                side_effect=FirewallNftCheckError("simulated nft -c rejection"),
            ):
                with self.assertRaises(FirewallRollbackPreflightError):
                    verify_firewall_rollback_preflight(
                        snapshots, watchdog, transaction_id=TX, expected_uid=uid,
                    )

    def test_prepared_or_rolling_back_state_is_not_authorized(self):
        uid = os.geteuid()
        for state in ("PREPARED", "ROLLING_BACK", "ARMED", "COMMITTED"):
            with self.subTest(state=state), tempfile.TemporaryDirectory() as root:
                snapshots, watchdog = self._setup(root, uid, {"state": state})
                with mock.patch("os.geteuid", return_value=uid), mock.patch(
                    "lib.firewall_rollback_preflight.capture_nftables_ruleset"
                ) as capture:
                    with self.assertRaises(FirewallRollbackPreflightError):
                        verify_firewall_rollback_preflight(
                            snapshots, watchdog, transaction_id=TX, expected_uid=uid,
                        )
                    capture.assert_not_called()

    def test_deadline_reason_requires_expired_deadline_and_same_boot(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as root:
            snapshots, watchdog = self._setup(root, uid)
            with mock.patch("os.geteuid", return_value=uid), mock.patch(
                "lib.firewall_rollback_preflight._read_current_boot_id",
                return_value=BOOT,
            ), mock.patch(
                "lib.firewall_rollback_preflight._read_current_time",
                return_value=1119.0,
            ), mock.patch(
                "lib.firewall_rollback_preflight.capture_nftables_ruleset"
            ) as capture:
                with self.assertRaises(FirewallRollbackPreflightError):
                    verify_firewall_rollback_preflight(
                        snapshots, watchdog, transaction_id=TX, expected_uid=uid,
                    )
                capture.assert_not_called()

    def test_deadline_reason_rejects_journal_transition_before_deadline(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as root:
            snapshots, watchdog = self._setup(
                root, uid, {"transition_time": 1119.0}
            )
            with mock.patch("os.geteuid", return_value=uid), mock.patch(
                "lib.firewall_rollback_preflight._read_current_boot_id",
                return_value=BOOT,
            ), mock.patch(
                "lib.firewall_rollback_preflight._read_current_time",
                return_value=1121.0,
            ), mock.patch(
                "lib.firewall_rollback_preflight.capture_nftables_ruleset"
            ) as capture:
                with self.assertRaises(FirewallRollbackPreflightError):
                    verify_firewall_rollback_preflight(
                        snapshots, watchdog, transaction_id=TX, expected_uid=uid,
                    )
                capture.assert_not_called()

    def test_deadline_reason_rejects_clock_before_journal_transition(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as root:
            snapshots, watchdog = self._setup(root, uid)
            with mock.patch("os.geteuid", return_value=uid), mock.patch(
                "lib.firewall_rollback_preflight._read_current_boot_id",
                return_value=BOOT,
            ), mock.patch(
                "lib.firewall_rollback_preflight._read_current_time",
                return_value=1120.5,
            ), mock.patch(
                "lib.firewall_rollback_preflight.capture_nftables_ruleset"
            ) as capture:
                with self.assertRaises(FirewallRollbackPreflightError):
                    verify_firewall_rollback_preflight(
                        snapshots, watchdog, transaction_id=TX, expected_uid=uid,
                    )
                capture.assert_not_called()

    def test_boot_changed_reason_requires_a_different_current_boot(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as root:
            snapshots, watchdog = self._setup(
                root, uid, {"reason": "boot_changed"}
            )
            with mock.patch("os.geteuid", return_value=uid), mock.patch(
                "lib.firewall_rollback_preflight._read_current_boot_id",
                return_value=BOOT,
            ), mock.patch(
                "lib.firewall_rollback_preflight._read_current_time",
                return_value=1121.0,
            ), mock.patch(
                "lib.firewall_rollback_preflight.capture_nftables_ruleset"
            ) as capture:
                with self.assertRaises(FirewallRollbackPreflightError):
                    verify_firewall_rollback_preflight(
                        snapshots, watchdog, transaction_id=TX, expected_uid=uid,
                    )
                capture.assert_not_called()

    def test_boot_changed_reason_accepts_different_current_boot(self):
        uid = os.geteuid()
        new_boot = "87654321-4321-8765-4321-876543218765"
        with tempfile.TemporaryDirectory() as root:
            snapshots, watchdog = self._setup(
                root, uid, {"reason": "boot_changed"}
            )
            with mock.patch("os.geteuid", return_value=uid), mock.patch(
                "lib.firewall_rollback_preflight._read_current_boot_id",
                return_value=new_boot,
            ), mock.patch(
                "lib.firewall_rollback_preflight._read_current_time",
                return_value=1121.0,
            ), mock.patch(
                "lib.firewall_rollback_preflight.capture_nftables_ruleset",
                return_value=live_ruleset(),
            ), mock.patch(
                "lib.firewall_rollback_preflight.check_rollback_batch",
                return_value={"checked": True, "applied": False, "mutated": False, "command": ["nft", "-c", "-f", "-"]},
            ):
                result = verify_firewall_rollback_preflight(
                    snapshots, watchdog, transaction_id=TX, expected_uid=uid,
                )
            self.assertEqual(result["rollback_reason"], "boot_changed")
            self.assertTrue(result["rollback_preflight_verified"])
            self.assertFalse(result["application_allowed"])
            self.assertFalse(result["nftables_mutated"])

    def test_unsupported_rollback_reason_is_rejected(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as root:
            snapshots, watchdog = self._setup(
                root, uid, {"reason": "ownership_changed"}
            )
            with mock.patch("os.geteuid", return_value=uid):
                with self.assertRaises(FirewallRollbackPreflightError):
                    verify_firewall_rollback_preflight(
                        snapshots, watchdog, transaction_id=TX, expected_uid=uid,
                    )

    def test_transaction_identity_mismatch_is_rejected(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as root:
            snapshots, watchdog = self._setup(root, uid)
            with mock.patch("os.geteuid", return_value=uid):
                with self.assertRaises(FirewallRollbackPreflightError):
                    verify_firewall_rollback_preflight(
                        snapshots, watchdog,
                        transaction_id="bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
                        expected_uid=uid,
                    )

    def test_live_capture_failure_fails_closed(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as root:
            snapshots, watchdog = self._setup(root, uid)
            with mock.patch("os.geteuid", return_value=uid), mock.patch(
                "lib.firewall_rollback_preflight._read_current_boot_id",
                return_value=BOOT,
            ), mock.patch(
                "lib.firewall_rollback_preflight._read_current_time",
                return_value=1121.0,
            ), mock.patch(
                "lib.firewall_rollback_preflight.capture_nftables_ruleset",
                side_effect=RuntimeError("simulated failure"),
            ):
                with self.assertRaises(FirewallRollbackPreflightError):
                    verify_firewall_rollback_preflight(
                        snapshots, watchdog, transaction_id=TX, expected_uid=uid,
                    )

    def test_refuses_when_transaction_lock_is_held(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as root:
            snapshots, watchdog = self._setup(root, uid)
            with mock.patch("os.geteuid", return_value=uid):
                with firewall_transaction_lock(watchdog, expected_uid=uid):
                    with mock.patch(
                        "lib.firewall_rollback_preflight.capture_nftables_ruleset"
                    ) as capture:
                        with self.assertRaises(FirewallRollbackPreflightError):
                            verify_firewall_rollback_preflight(
                                snapshots, watchdog, transaction_id=TX,
                                expected_uid=uid,
                            )
                        capture.assert_not_called()


if __name__ == "__main__":
    unittest.main()
