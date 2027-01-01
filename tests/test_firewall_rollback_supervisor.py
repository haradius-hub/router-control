"""Tests for the bounded process supervisor used by firewall rollback."""
from __future__ import annotations

import time
import unittest

from lib.firewall_rollback_supervisor import (
    FirewallRollbackSupervisorError,
    MAX_WORKER_RESPONSE_BYTES,
    _decode_worker_response,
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


class FirewallRollbackSupervisorTests(unittest.TestCase):
    def test_timeout_terminates_hung_child(self):
        started = time.monotonic()
        with self.assertRaises(FirewallRollbackSupervisorError):
            _run_bounded_process(_child_hangs, (), timeout=0.2)
        self.assertLess(time.monotonic() - started, 4.0)

    def test_oversized_child_response_is_rejected(self):
        with self.assertRaises(FirewallRollbackSupervisorError):
            _run_bounded_process(_child_sends_oversized, (), timeout=3.0)

    def test_invalid_child_payload_is_rejected(self):
        payload = _run_bounded_process(_child_sends_invalid, (), timeout=3.0)
        with self.assertRaises(FirewallRollbackSupervisorError):
            _decode_worker_response(payload, TX)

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
