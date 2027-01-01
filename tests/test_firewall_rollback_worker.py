"""Tests for the non-mutating firewall rollback worker boundary."""
from __future__ import annotations

import unittest
from unittest import mock

from lib.firewall_rollback_progress import FirewallRollbackProgressError
from lib.firewall_rollback_worker import (
    FirewallRollbackWorkerError,
    run_firewall_rollback_worker_check,
)

TX = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"


def safe_preflight_report():
    return {
        "transaction_id": TX,
        "journal_state": "ROLLBACK_REQUIRED",
        "rollback_reason": "deadline_expired",
        "prior_state": "owned",
        "journal_verified": True,
        "snapshot_verified": True,
        "fingerprint_verified": True,
        "batch_check_verified": True,
        "rollback_preflight_verified": True,
        "rollback_worker_ready": False,
        "rollback_allowed": False,
        "application_allowed": False,
        "nftables_mutated": False,
        "journal_changed": False,
        "next_step": "design_mutating_worker_after_security_review",
        "batch_check": {
            "checked": True,
            "applied": False,
            "mutated": False,
            "command": ["nft", "-c", "-f", "-"],
        },
        # The worker must not expose this plan in its own report.
        "restore_plan": {"nftables_batch": "sensitive generated batch\n"},
    }


class FirewallRollbackWorkerTests(unittest.TestCase):
    def setUp(self):
        self.create_progress = mock.patch(
            "lib.firewall_rollback_worker.create_rollback_progress"
        )
        self.advance_progress = mock.patch(
            "lib.firewall_rollback_worker.advance_rollback_progress"
        )
        self.create_progress_mock = self.create_progress.start()
        self.create_progress_mock.side_effect = lambda *args, **kwargs: {
            "schema": 1,
            "transaction_id": kwargs["transaction_id"],
            "attempt_id": kwargs["attempt_id"],
            "phase": "CHECK_STARTED",
            "sequence": 0,
        }
        self.advance_progress_mock = self.advance_progress.start()
        self.addCleanup(self.create_progress.stop)
        self.addCleanup(self.advance_progress.stop)

    def test_returns_reduced_check_only_report(self):
        preflight = mock.Mock(return_value=safe_preflight_report())
        result = run_firewall_rollback_worker_check(
            "/snapshots", "/watchdog", transaction_id=TX,
            expected_uid=1000, preflight=preflight,
        )
        preflight.assert_called_once_with(
            "/snapshots", "/watchdog",
            transaction_id=TX, expected_uid=1000,
        )
        self.assertEqual(result["worker_mode"], "check_only")
        self.assertEqual(result["progress_phase"], "CHECK_ONLY_VERIFIED")
        self.assertEqual(
            result["next_step"], "design_mutating_worker_after_security_review"
        )
        self.assertEqual(
            result["attempt_id"],
            self.create_progress_mock.call_args.kwargs["attempt_id"],
        )
        self.assertEqual(
            self.advance_progress_mock.call_args.kwargs["attempt_id"],
            result["attempt_id"],
        )
        self.assertEqual(
            self.advance_progress_mock.call_args.kwargs["transaction_id"], TX
        )
        self.assertEqual(
            self.advance_progress_mock.call_args.kwargs["new_phase"],
            "CHECK_ONLY_VERIFIED",
        )
        self.assertTrue(result["preflight_verified"])
        self.assertTrue(result["nftables_check_verified"])
        self.assertFalse(result["journal_changed"])
        self.assertFalse(result["nftables_mutated"])
        self.assertFalse(result["rollback_allowed"])
        self.assertFalse(result["application_allowed"])
        self.assertFalse(result["worker_ready"])
        self.assertNotIn("restore_plan", result)
        self.assertNotIn("nftables_batch", result)

    def test_rejects_report_that_claims_mutation_or_authorization(self):
        report = safe_preflight_report()
        report["nftables_mutated"] = True
        with self.assertRaises(FirewallRollbackWorkerError):
            run_firewall_rollback_worker_check(
                "/snapshots", "/watchdog", transaction_id=TX,
                preflight=lambda *args, **kwargs: report,
            )

    def test_rejects_incomplete_check_only_evidence(self):
        report = safe_preflight_report()
        report["batch_check"]["applied"] = True
        with self.assertRaises(FirewallRollbackWorkerError):
            run_firewall_rollback_worker_check(
                "/snapshots", "/watchdog", transaction_id=TX,
                preflight=lambda *args, **kwargs: report,
            )

    def test_rejects_wrong_transaction(self):
        report = safe_preflight_report()
        report["transaction_id"] = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
        with self.assertRaises(FirewallRollbackWorkerError):
            run_firewall_rollback_worker_check(
                "/snapshots", "/watchdog", transaction_id=TX,
                preflight=lambda *args, **kwargs: report,
            )

    def test_rejects_rolling_back_or_other_journal_state(self):
        report = safe_preflight_report()
        report["journal_state"] = "ROLLING_BACK"
        with self.assertRaises(FirewallRollbackWorkerError):
            run_firewall_rollback_worker_check(
                "/snapshots", "/watchdog", transaction_id=TX,
                preflight=lambda *args, **kwargs: report,
            )

    def test_preflight_failure_is_wrapped_and_fails_closed(self):
        def fail(*args, **kwargs):
            raise RuntimeError("simulated failure")

        with self.assertRaises(FirewallRollbackWorkerError):
            run_firewall_rollback_worker_check(
                "/snapshots", "/watchdog", transaction_id=TX,
                preflight=fail,
            )
        self.assertEqual(
            self.advance_progress_mock.call_args.kwargs["new_phase"], "FAILED_LOCKED"
        )


    def test_progress_creation_failure_prevents_preflight(self):
        self.create_progress_mock.side_effect = FirewallRollbackProgressError(
            "storage unavailable"
        )
        preflight = mock.Mock()
        with self.assertRaises(FirewallRollbackWorkerError):
            run_firewall_rollback_worker_check(
                "/snapshots", "/watchdog", transaction_id=TX,
                preflight=preflight,
            )
        preflight.assert_not_called()
        self.advance_progress_mock.assert_not_called()

    def test_successful_preflight_but_progress_commit_failure_fails_closed(self):
        self.advance_progress_mock.side_effect = FirewallRollbackProgressError(
            "cannot persist verified phase"
        )
        preflight = mock.Mock(return_value=safe_preflight_report())
        with self.assertRaises(FirewallRollbackWorkerError):
            run_firewall_rollback_worker_check(
                "/snapshots", "/watchdog", transaction_id=TX,
                preflight=preflight,
            )
        preflight.assert_called_once()
        self.assertEqual(
            self.advance_progress_mock.call_args.kwargs["new_phase"],
            "CHECK_ONLY_VERIFIED",
        )

    def test_preflight_failure_and_failed_locked_persistence_fails_closed(self):
        self.advance_progress_mock.side_effect = FirewallRollbackProgressError(
            "cannot persist failure phase"
        )
        preflight = mock.Mock(side_effect=RuntimeError("simulated preflight failure"))
        with self.assertRaises(FirewallRollbackWorkerError):
            run_firewall_rollback_worker_check(
                "/snapshots", "/watchdog", transaction_id=TX,
                preflight=preflight,
            )
        preflight.assert_called_once()
        self.assertEqual(
            self.advance_progress_mock.call_args.kwargs["new_phase"],
            "FAILED_LOCKED",
        )

    def test_invalid_transaction_id_is_rejected_before_preflight(self):
        preflight = mock.Mock()
        with self.assertRaises(FirewallRollbackWorkerError):
            run_firewall_rollback_worker_check(
                "/snapshots", "/watchdog", transaction_id="../bad",
                preflight=preflight,
            )
        preflight.assert_not_called()


if __name__ == "__main__":
    unittest.main()
