"""Tests for the bounded process supervisor used by firewall rollback."""
from __future__ import annotations

import time
import unittest
from unittest.mock import patch

from lib.firewall_rollback_supervisor import (
    FirewallRollbackSupervisorError,
    MAX_WORKER_RESPONSE_BYTES,
    _decode_worker_response,
    _worker_process_entry,
    _run_bounded_process,
    run_isolated_firewall_rollback_worker_check,
)

TX = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"


def _child_hangs(connection):
    time.sleep(10)
    connection.send_bytes(b"late")
    connection.close()


def _child_sends_oversized(connection):
    connection.send_bytes(b"x" * (MAX_WORKER_RESPONSE_BYTES + 1))
    connection.close()


def _child_sends_invalid(connection):
    connection.send_bytes(b"not-json")
    connection.close()


def _child_crashes(connection):
    connection.close()
    raise SystemExit(7)


class FirewallRollbackSupervisorTests(unittest.TestCase):
    def test_timeout_terminates_hung_child(self):
        started = time.monotonic()
        with self.assertRaises(FirewallRollbackSupervisorError):
            _run_bounded_process(_child_hangs, (), timeout=0.2)
        self.assertLess(time.monotonic() - started, 4.0)

    def test_exit_callback_runs_only_after_timed_out_child_is_reaped(self):
        called = []
        with self.assertRaises(FirewallRollbackSupervisorError):
            _run_bounded_process(
                _child_hangs, (), timeout=0.2,
                after_child_exit=lambda: called.append(True),
            )
        self.assertEqual(called, [True])

    def test_oversized_child_response_is_rejected(self):
        with self.assertRaises(FirewallRollbackSupervisorError):
            _run_bounded_process(_child_sends_oversized, (), timeout=3.0)

    def test_invalid_child_payload_is_rejected(self):
        payload = _run_bounded_process(_child_sends_invalid, (), timeout=3.0)
        with self.assertRaises(FirewallRollbackSupervisorError):
            _decode_worker_response(payload, TX)

    def test_child_crash_without_response_is_rejected(self):
        called = []
        with self.assertRaises(FirewallRollbackSupervisorError):
            _run_bounded_process(
                _child_crashes, (), timeout=3.0,
                after_child_exit=lambda: called.append(True),
            )
        self.assertEqual(called, [True])

    def test_worker_entry_emits_only_minimal_verified_envelope(self):
        report = {
            "transaction_id": TX,
            "worker_mode": "check_only",
            "progress_phase": "CHECK_ONLY_VERIFIED",
            "preflight_verified": True,
            "journal_changed": False,
            "nftables_mutated": False,
            "rollback_allowed": False,
            "application_allowed": False,
            "worker_ready": False,
        }

        class CaptureConnection:
            def __init__(self):
                self.payload = None
                self.closed = False

            def send_bytes(self, payload):
                self.payload = payload

            def close(self):
                self.closed = True

        connection = CaptureConnection()
        with patch(
            "lib.firewall_rollback_worker.run_firewall_rollback_worker_check",
            return_value=report,
        ):
            _worker_process_entry(
                connection, "/snapshots", "/watchdog", TX, 0
            )

        self.assertTrue(connection.closed)
        self.assertEqual(
            _decode_worker_response(connection.payload, TX)["status"],
            "verified",
        )
        self.assertNotIn(b"restore", connection.payload)
        self.assertNotIn(b"nftables_batch", connection.payload)

    def test_worker_entry_fails_closed_when_worker_raises(self):
        class CaptureConnection:
            payload = None

            def send_bytes(self, payload):
                self.payload = payload

            def close(self):
                pass

        connection = CaptureConnection()
        with patch(
            "lib.firewall_rollback_worker.run_firewall_rollback_worker_check",
            side_effect=RuntimeError("private diagnostic"),
        ):
            _worker_process_entry(
                connection, "/snapshots", "/watchdog", TX, 0
            )

        self.assertEqual(
            _decode_worker_response(connection.payload, TX)["status"],
            "failed_locked",
        )
        self.assertNotIn(b"private diagnostic", connection.payload)

    def test_invalid_transaction_is_rejected_before_process_start(self):
        with self.assertRaises(FirewallRollbackSupervisorError):
            run_isolated_firewall_rollback_worker_check(
                "/snapshots", "/watchdog", transaction_id="../bad"
            )

    def test_invalid_timeout_is_rejected(self):
        with self.assertRaises(FirewallRollbackSupervisorError):
            _run_bounded_process(_child_hangs, (), timeout=0)


if __name__ == "__main__":
    unittest.main()
