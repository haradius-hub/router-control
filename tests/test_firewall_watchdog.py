import unittest
import uuid

from lib.firewall_watchdog import (
    WatchdogJournalError,
    evaluate_watchdog_journal,
    validate_watchdog_journal,
)


BOOT = "12345678-1234-5678-1234-567812345678"


def journal(**overrides):
    value = {
        "schema": 2,
        "transaction_id": "tx-001",
        "state": "ARMED",
        "snapshot_id": "snapshot-001",
        "boot_id": BOOT,
        "created_at": 1000.0,
        "deadline_at": 1100.0,
        "last_transition_at": 1001.0,
        "reason": "armed",
        "fingerprint_evidence": {
            "schema": 1, "family": "inet", "table": "router_control_zones",
            "sha256": "a" * 64, "object_count": 2,
            "transaction_id": "tx-001", "snapshot_id": "snapshot-001",
            "boot_id": BOOT, "journal_schema": 2,
        },
    }
    value.update(overrides)
    return value


class FirewallWatchdogTests(unittest.TestCase):
    def test_valid_journal_is_accepted(self):
        self.assertEqual(validate_watchdog_journal(journal())["state"], "ARMED")

    def test_unknown_or_missing_fields_are_rejected(self):
        value = journal()
        value["extra"] = "not allowed"
        with self.assertRaises(WatchdogJournalError):
            validate_watchdog_journal(value)
        value = journal()
        del value["snapshot_id"]
        with self.assertRaises(WatchdogJournalError):
            validate_watchdog_journal(value)

    def test_unknown_state_and_reason_are_rejected(self):
        with self.assertRaises(WatchdogJournalError):
            validate_watchdog_journal(journal(state="APPLY_NOW"))
        with self.assertRaises(WatchdogJournalError):
            validate_watchdog_journal(journal(reason="run shell"))
        with self.assertRaises(WatchdogJournalError):
            validate_watchdog_journal(journal(state=[]))
        with self.assertRaises(WatchdogJournalError):
            validate_watchdog_journal(journal(reason=[]))

    def test_invalid_time_values_are_rejected(self):
        for value in (True, float("nan"), float("inf"), -1, "1100"):
            with self.subTest(value=value):
                with self.assertRaises(WatchdogJournalError):
                    validate_watchdog_journal(journal(deadline_at=value))

    def test_deadline_must_follow_creation(self):
        with self.assertRaises(WatchdogJournalError):
            validate_watchdog_journal(journal(deadline_at=1000.0))

    def test_armed_before_deadline_waits(self):
        result = evaluate_watchdog_journal(journal(), current_boot_id=BOOT, now=1050)
        self.assertEqual(result["action"], "WAIT_FOR_CONFIRMATION")
        self.assertFalse(result["rollback_executed"])
        self.assertFalse(result["nftables_mutated"])

    def test_expired_deadline_requests_rollback_only(self):
        result = evaluate_watchdog_journal(journal(), current_boot_id=BOOT, now=1100)
        self.assertEqual(result["state"], "ROLLBACK_REQUIRED")
        self.assertEqual(result["reason"], "deadline_expired")
        self.assertFalse(result["rollback_executed"])

    def test_changed_boot_id_requests_rollback_only(self):
        other_boot = str(uuid.uuid4())
        result = evaluate_watchdog_journal(journal(), current_boot_id=other_boot, now=1050)
        self.assertEqual(result["state"], "ROLLBACK_REQUIRED")
        self.assertEqual(result["reason"], "boot_changed")
        self.assertFalse(result["rollback_executed"])

    def test_terminal_states_do_not_request_actions(self):
        for state in ("COMMITTED", "ROLLED_BACK"):
            result = evaluate_watchdog_journal(
                journal(state=state), current_boot_id=BOOT, now=1050
            )
            self.assertEqual(result["action"], "NO_ACTION")

    def test_prepared_state_waits_for_arm(self):
        result = evaluate_watchdog_journal(
            journal(state="PREPARED", reason="prepared", fingerprint_evidence=None),
            current_boot_id=BOOT, now=1050,
        )
        self.assertEqual(result["action"], "WAIT_FOR_ARM")

    def test_locked_state_requires_administrator(self):
        result = evaluate_watchdog_journal(
            journal(state="FAILED_LOCKED", reason="journal_invalid"),
            current_boot_id=BOOT, now=1050,
        )
        self.assertEqual(result["action"], "STOP_AND_REQUIRE_ADMIN")


if __name__ == "__main__":
    unittest.main()
