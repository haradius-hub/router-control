import os
import tempfile
import unittest
from unittest import mock

from lib.firewall_transaction_lock import firewall_transaction_lock
from lib.firewall_watchdog import WatchdogJournalError
from lib.firewall_watchdog_check import check_watchdog_journal, main
from lib.firewall_watchdog_store import (
    _update_watchdog_journal_with_transaction_lock_held,
    write_watchdog_journal,
)

BOOT = "12345678-1234-5678-1234-567812345678"


def journal(**overrides):
    value = {
        "schema": 2,
        "transaction_id": "tx-check-001",
        "state": "ARMED",
        "snapshot_id": "snapshot-check-001",
        "boot_id": BOOT,
        "created_at": 1000.0,
        "deadline_at": 1100.0,
        "last_transition_at": 1001.0,
        "reason": "armed",
        "fingerprint_evidence": {
            "schema": 1, "family": "inet", "table": "router_control_zones",
            "sha256": "a" * 64, "object_count": 2,
            "transaction_id": "tx-check-001", "snapshot_id": "snapshot-check-001",
            "boot_id": BOOT, "journal_schema": 2,
        },
    }
    value.update(overrides)
    return value


class FirewallWatchdogCheckTests(unittest.TestCase):
    def _write(self, directory, uid, value=None):
        record = value or journal()
        prepared = dict(record)
        prepared.update({
            "state": "PREPARED",
            "reason": "prepared",
            "last_transition_at": record["created_at"],
            "fingerprint_evidence": None,
        })
        evidence = record["fingerprint_evidence"]
        fingerprint = {
            **{key: evidence[key] for key in (
                "schema", "family", "table", "sha256", "object_count"
            )},
            "application_allowed": False,
            "nftables_mutated": False,
        }
        with mock.patch("os.geteuid", return_value=uid):
            write_watchdog_journal(
                directory, "journal.json", prepared, expected_uid=uid
            )
            with firewall_transaction_lock(directory, expected_uid=uid):
                _update_watchdog_journal_with_transaction_lock_held(
                    directory, "journal.json",
                    expected_transaction_id=record["transaction_id"],
                    expected_state="PREPARED", new_state="ARMED",
                    reason="armed", now=record["last_transition_at"],
                    fingerprint=fingerprint, expected_uid=uid,
                )

    def test_valid_journal_is_reported_read_only(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as directory:
            self._write(directory, uid)
            with mock.patch("os.geteuid", return_value=uid):
                result = check_watchdog_journal(
                    directory, "journal.json", current_boot_id=BOOT,
                    now=1050, expected_uid=uid,
                )
            self.assertEqual(result["action"], "WAIT_FOR_CONFIRMATION")
            self.assertEqual(result["transaction_id"], "tx-check-001")
            self.assertFalse(result["journal_changed"])
            self.assertFalse(result["nftables_mutated"])
            self.assertFalse(result["rollback_executed"])

    def test_expired_deadline_only_requests_rollback(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as directory:
            self._write(directory, uid)
            with mock.patch("os.geteuid", return_value=uid):
                result = check_watchdog_journal(
                    directory, "journal.json", current_boot_id=BOOT,
                    now=1100, expected_uid=uid,
                )
            self.assertEqual(result["action"], "ROLLBACK_REQUIRED")
            self.assertEqual(result["reason"], "deadline_expired")
            self.assertFalse(result["rollback_executed"])
            self.assertFalse(result["journal_changed"])

    def test_changed_boot_only_requests_rollback(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as directory:
            self._write(directory, uid)
            with mock.patch("os.geteuid", return_value=uid):
                result = check_watchdog_journal(
                    directory, "journal.json",
                    current_boot_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                    now=1050, expected_uid=uid,
                )
            self.assertEqual(result["action"], "ROLLBACK_REQUIRED")
            self.assertEqual(result["reason"], "boot_changed")
            self.assertFalse(result["rollback_executed"])

    def test_corrupt_or_missing_journal_fails_closed(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as directory:
            with mock.patch("os.geteuid", return_value=uid):
                missing = check_watchdog_journal(
                    directory, "missing.json", current_boot_id=BOOT,
                    now=1050, expected_uid=uid,
                )
            self.assertEqual(missing["action"], "STOP_AND_REQUIRE_ADMIN")
            self.assertFalse(missing["journal_changed"])
            self._write(directory, uid)
            with open(os.path.join(directory, "journal.json"), "wb") as handle:
                handle.write(b"{broken")
            with mock.patch("os.geteuid", return_value=uid):
                corrupt = check_watchdog_journal(
                    directory, "journal.json", current_boot_id=BOOT,
                    now=1050, expected_uid=uid,
                )
            self.assertEqual(corrupt["state"], "FAILED_LOCKED")
            self.assertEqual(corrupt["reason"], "journal_invalid")

    def test_missing_or_invalid_boot_id_fails_closed(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as directory:
            self._write(directory, uid)
            with mock.patch("os.geteuid", return_value=uid):
                invalid = check_watchdog_journal(
                    directory, "journal.json", current_boot_id="not-a-uuid",
                    now=1050, expected_uid=uid,
                )
                self.assertEqual(invalid["action"], "STOP_AND_REQUIRE_ADMIN")
                with mock.patch(
                    "lib.firewall_watchdog_check._read_current_boot_id",
                    side_effect=WatchdogJournalError("missing"),
                ):
                    unavailable = check_watchdog_journal(
                        directory, "journal.json", now=1050, expected_uid=uid,
                    )
            self.assertEqual(unavailable["state"], "FAILED_LOCKED")

    def test_unavailable_system_time_fails_closed(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as directory:
            self._write(directory, uid)
            with mock.patch("os.geteuid", return_value=uid):
                with mock.patch(
                    "lib.firewall_watchdog_check._read_current_time",
                    side_effect=WatchdogJournalError("clock"),
                ):
                    result = check_watchdog_journal(
                        directory, "journal.json", current_boot_id=BOOT,
                        expected_uid=uid,
                    )
            self.assertEqual(result["action"], "STOP_AND_REQUIRE_ADMIN")
            self.assertEqual(result["state"], "FAILED_LOCKED")

    def test_checker_does_not_change_journal_bytes(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as directory:
            self._write(directory, uid)
            path = os.path.join(directory, "journal.json")
            with open(path, "rb") as handle:
                before = handle.read()
            with mock.patch("os.geteuid", return_value=uid):
                check_watchdog_journal(
                    directory, "journal.json", current_boot_id=BOOT,
                    now=1050, expected_uid=uid,
                )
            with open(path, "rb") as handle:
                after = handle.read()
            self.assertEqual(after, before)

    def test_cli_reports_json_and_exit_code_for_rollback_required(self):
        report = {"action": "ROLLBACK_REQUIRED", "state": "ROLLBACK_REQUIRED",
                  "reason": "deadline_expired", "rollback_executed": False}
        output = []
        with mock.patch("lib.firewall_watchdog_check.check_watchdog_journal",
                        return_value=report), mock.patch("builtins.print",
                        side_effect=output.append):
            code = main(["--directory", "/tmp/journal", "--filename", "active.json"])
        self.assertEqual(code, 2)
        self.assertEqual(len(output), 1)
        self.assertIn('"rollback_executed": false', output[0])

    def test_cli_uses_nonzero_exit_for_locked_state(self):
        report = {"action": "STOP_AND_REQUIRE_ADMIN", "state": "FAILED_LOCKED"}
        with mock.patch("lib.firewall_watchdog_check.check_watchdog_journal",
                        return_value=report), mock.patch("builtins.print"):
            self.assertEqual(main([]), 3)

    def test_checker_refuses_to_evaluate_while_transaction_lock_is_held(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as directory:
            self._write(directory, uid)
            with mock.patch("os.geteuid", return_value=uid):
                with firewall_transaction_lock(directory, expected_uid=uid):
                    with mock.patch("lib.firewall_watchdog_check.read_watchdog_journal") as read_journal:
                        result = check_watchdog_journal(directory, "journal.json", current_boot_id=BOOT, now=1050, expected_uid=uid)
                        read_journal.assert_not_called()
            self.assertEqual(result["state"], "FAILED_LOCKED")
            self.assertEqual(result["reason"], "transaction_lock_unavailable")
            self.assertEqual(result["action"], "STOP_AND_REQUIRE_ADMIN")
            self.assertFalse(result["journal_changed"])
            self.assertFalse(result["nftables_mutated"])

if __name__ == "__main__":
    unittest.main()
