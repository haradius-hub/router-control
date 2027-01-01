"""Tests for durable, non-authorizing rollback progress evidence."""
from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest import mock

from lib.firewall_rollback_progress import (
    FirewallRollbackProgressError,
    advance_rollback_progress,
    create_rollback_progress,
    mark_check_only_progress_failed_after_child_exit,
    recover_check_only_progress_after_supervisor_restart,
    read_rollback_progress,
)

TX = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
ATTEMPT = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"


class FirewallRollbackProgressTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = os.path.join(self.temp.name, "watchdog")
        os.mkdir(self.directory, 0o700)
        self.uid = os.geteuid()
        self.privilege = mock.patch("os.geteuid", return_value=self.uid)
        self.privilege.start()
        self.addCleanup(self.privilege.stop)

    def test_create_and_read_check_started_record(self):
        created = create_rollback_progress(
            self.directory, transaction_id=TX, attempt_id=ATTEMPT,
            expected_uid=self.uid,
        )
        self.assertEqual(created["phase"], "CHECK_STARTED")
        self.assertEqual(created["sequence"], 0)
        self.assertEqual(
            read_rollback_progress(
                self.directory, transaction_id=TX, expected_uid=self.uid
            ),
            created,
        )
        path = os.path.join(self.directory, f"rollback-progress-{TX}.json")
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)

    def test_create_is_create_only(self):
        create_rollback_progress(
            self.directory, transaction_id=TX, attempt_id=ATTEMPT,
            expected_uid=self.uid,
        )
        with self.assertRaises(FirewallRollbackProgressError):
            create_rollback_progress(
                self.directory, transaction_id=TX, expected_uid=self.uid
            )
        # Simulate a process disappearing after CHECK_STARTED: a new attempt
        # must not overwrite the durable record or silently resume the check.
        persisted = read_rollback_progress(
            self.directory, transaction_id=TX, expected_uid=self.uid
        )
        self.assertEqual(persisted["attempt_id"], ATTEMPT)
        self.assertEqual(persisted["phase"], "CHECK_STARTED")
        self.assertEqual(persisted["sequence"], 0)

    def test_check_only_verified_is_durable_terminal_phase(self):
        create_rollback_progress(
            self.directory, transaction_id=TX, attempt_id=ATTEMPT,
            expected_uid=self.uid,
        )
        updated = advance_rollback_progress(
            self.directory, transaction_id=TX, attempt_id=ATTEMPT,
            expected_phase="CHECK_STARTED", new_phase="CHECK_ONLY_VERIFIED",
            expected_sequence=0, expected_uid=self.uid,
        )
        self.assertEqual(updated["phase"], "CHECK_ONLY_VERIFIED")
        self.assertEqual(updated["sequence"], 1)
        self.assertEqual(
            read_rollback_progress(
                self.directory, transaction_id=TX, expected_uid=self.uid
            ),
            updated,
        )
        with self.assertRaises(FirewallRollbackProgressError):
            advance_rollback_progress(
                self.directory, transaction_id=TX, attempt_id=ATTEMPT,
                expected_phase="CHECK_ONLY_VERIFIED", new_phase="FAILED_LOCKED",
                expected_sequence=1, expected_uid=self.uid,
            )

    def test_failed_locked_is_terminal(self):
        create_rollback_progress(
            self.directory, transaction_id=TX, attempt_id=ATTEMPT,
            expected_uid=self.uid,
        )
        result = advance_rollback_progress(
            self.directory, transaction_id=TX, attempt_id=ATTEMPT,
            expected_phase="CHECK_STARTED", new_phase="FAILED_LOCKED",
            expected_sequence=0, expected_uid=self.uid,
        )
        self.assertEqual(result["phase"], "FAILED_LOCKED")

    def test_child_exit_recovery_marks_only_check_started_failed_locked(self):
        create_rollback_progress(
            self.directory, transaction_id=TX, attempt_id=ATTEMPT,
            expected_uid=self.uid,
        )
        recovered = mark_check_only_progress_failed_after_child_exit(
            self.directory, transaction_id=TX, expected_uid=self.uid,
        )
        self.assertEqual(recovered["phase"], "FAILED_LOCKED")
        self.assertEqual(recovered["sequence"], 1)
        self.assertEqual(
            read_rollback_progress(
                self.directory, transaction_id=TX, expected_uid=self.uid
            ),
            recovered,
        )

    def test_child_exit_recovery_does_not_change_terminal_records(self):
        for terminal in ("CHECK_ONLY_VERIFIED", "FAILED_LOCKED"):
            with self.subTest(terminal=terminal):
                create_rollback_progress(
                    self.directory, transaction_id=TX, attempt_id=ATTEMPT,
                    expected_uid=self.uid,
                )
                advance_rollback_progress(
                    self.directory, transaction_id=TX, attempt_id=ATTEMPT,
                    expected_phase="CHECK_STARTED", new_phase=terminal,
                    expected_sequence=0, expected_uid=self.uid,
                )
                before = read_rollback_progress(
                    self.directory, transaction_id=TX, expected_uid=self.uid
                )
                after = mark_check_only_progress_failed_after_child_exit(
                    self.directory, transaction_id=TX, expected_uid=self.uid,
                )
                self.assertEqual(after, before)
                os.unlink(os.path.join(
                    self.directory, f"rollback-progress-{TX}.json"
                ))

    def test_child_exit_recovery_missing_record_is_noop(self):
        self.assertIsNone(
            mark_check_only_progress_failed_after_child_exit(
                self.directory, transaction_id=TX, expected_uid=self.uid,
            )
        )

    def _proc_fixture(self, *, pid=4242, starttime=98765, state="S", boot="11111111-2222-4333-8444-555555555555"):
        proc = os.path.join(self.temp.name, "proc")
        os.makedirs(os.path.join(proc, str(pid)))
        stat_fields = [state] + ["0"] * 18 + [str(starttime)]
        with open(os.path.join(proc, str(pid), "stat"), "w", encoding="ascii") as handle:
            handle.write(f"{pid} (worker with spaces) " + " ".join(stat_fields))
        boot_path = os.path.join(self.temp.name, "boot_id")
        with open(boot_path, "w", encoding="ascii") as handle:
            handle.write(boot)
        return proc, boot_path

    def _create_with_identity(self):
        return create_rollback_progress(
            self.directory, transaction_id=TX, attempt_id=ATTEMPT,
            expected_uid=self.uid,
            worker_identity={"pid": 4242, "starttime": 98765, "boot_id": "11111111-2222-4333-8444-555555555555"},
        )

    def test_restart_recovery_keeps_matching_live_worker(self):
        boot = "11111111-2222-4333-8444-555555555555"
        proc, boot_path = self._proc_fixture(boot=boot)
        self._create_with_identity()
        result = recover_check_only_progress_after_supervisor_restart(self.directory, transaction_id=TX, expected_uid=self.uid, proc_root=proc, boot_id_path=boot_path)
        self.assertEqual(result["phase"], "CHECK_STARTED")

    def test_restart_recovery_marks_missing_worker_failed_locked(self):
        boot = "11111111-2222-4333-8444-555555555555"
        proc, boot_path = self._proc_fixture(boot=boot)
        self._create_with_identity()
        os.unlink(os.path.join(proc, "4242", "stat"))
        result = recover_check_only_progress_after_supervisor_restart(self.directory, transaction_id=TX, expected_uid=self.uid, proc_root=proc, boot_id_path=boot_path)
        self.assertEqual(result["phase"], "FAILED_LOCKED")

    def test_restart_recovery_detects_pid_reuse(self):
        boot = "11111111-2222-4333-8444-555555555555"
        proc, boot_path = self._proc_fixture(boot=boot, starttime=98766)
        self._create_with_identity()
        result = recover_check_only_progress_after_supervisor_restart(self.directory, transaction_id=TX, expected_uid=self.uid, proc_root=proc, boot_id_path=boot_path)
        self.assertEqual(result["phase"], "FAILED_LOCKED")

    def test_restart_recovery_detects_previous_boot(self):
        proc, boot_path = self._proc_fixture(boot="aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee")
        self._create_with_identity()
        result = recover_check_only_progress_after_supervisor_restart(self.directory, transaction_id=TX, expected_uid=self.uid, proc_root=proc, boot_id_path=boot_path)
        self.assertEqual(result["phase"], "FAILED_LOCKED")

    def test_restart_recovery_fails_closed_when_procfs_unreadable(self):
        boot = "11111111-2222-4333-8444-555555555555"
        proc, boot_path = self._proc_fixture(boot=boot)
        self._create_with_identity()
        os.unlink(os.path.join(proc, "4242", "stat"))
        os.mkdir(os.path.join(proc, "4242", "stat"))
        with self.assertRaises(FirewallRollbackProgressError):
            recover_check_only_progress_after_supervisor_restart(self.directory, transaction_id=TX, expected_uid=self.uid, proc_root=proc, boot_id_path=boot_path)
        self.assertEqual(read_rollback_progress(self.directory, transaction_id=TX, expected_uid=self.uid)["phase"], "CHECK_STARTED")

    def test_restart_recovery_preserves_terminal_record(self):
        self._create_with_identity()
        terminal = advance_rollback_progress(self.directory, transaction_id=TX, attempt_id=ATTEMPT, expected_phase="CHECK_STARTED", new_phase="CHECK_ONLY_VERIFIED", expected_sequence=0, expected_uid=self.uid)
        result = recover_check_only_progress_after_supervisor_restart(self.directory, transaction_id=TX, expected_uid=self.uid)
        self.assertEqual(result, terminal)

    def test_compare_and_swap_rejects_wrong_attempt_or_stale_sequence(self):
        create_rollback_progress(
            self.directory, transaction_id=TX, attempt_id=ATTEMPT,
            expected_uid=self.uid,
        )
        with self.assertRaises(FirewallRollbackProgressError):
            advance_rollback_progress(
                self.directory, transaction_id=TX,
                attempt_id="cccccccc-cccc-4ccc-8ccc-cccccccccccc",
                expected_phase="CHECK_STARTED", new_phase="CHECK_ONLY_VERIFIED",
                expected_sequence=0, expected_uid=self.uid,
            )
        with self.assertRaises(FirewallRollbackProgressError):
            advance_rollback_progress(
                self.directory, transaction_id=TX, attempt_id=ATTEMPT,
                expected_phase="CHECK_STARTED", new_phase="CHECK_ONLY_VERIFIED",
                expected_sequence=1, expected_uid=self.uid,
            )


    def test_concurrent_compare_and_swap_allows_only_one_transition(self):
        create_rollback_progress(
            self.directory, transaction_id=TX, attempt_id=ATTEMPT,
            expected_uid=self.uid,
        )
        barrier = threading.Barrier(2)

        def advance():
            barrier.wait(timeout=5)
            try:
                advance_rollback_progress(
                    self.directory, transaction_id=TX, attempt_id=ATTEMPT,
                    expected_phase="CHECK_STARTED",
                    new_phase="CHECK_ONLY_VERIFIED",
                    expected_sequence=0, expected_uid=self.uid,
                )
                return "success"
            except FirewallRollbackProgressError:
                return "rejected"

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _: advance(), range(2)))

        self.assertCountEqual(outcomes, ["success", "rejected"])
        final = read_rollback_progress(
            self.directory, transaction_id=TX, expected_uid=self.uid
        )
        self.assertEqual(final["phase"], "CHECK_ONLY_VERIFIED")
        self.assertEqual(final["sequence"], 1)

    def test_record_tampering_is_detected(self):
        create_rollback_progress(
            self.directory, transaction_id=TX, attempt_id=ATTEMPT,
            expected_uid=self.uid,
        )
        path = os.path.join(self.directory, f"rollback-progress-{TX}.json")
        with open(path, "r+", encoding="utf-8") as handle:
            envelope = json.load(handle)
            envelope["record"]["phase"] = "CHECK_ONLY_VERIFIED"
            handle.seek(0)
            json.dump(envelope, handle)
            handle.truncate()
        with self.assertRaises(FirewallRollbackProgressError):
            read_rollback_progress(
                self.directory, transaction_id=TX, expected_uid=self.uid
            )

    def test_symlink_progress_file_is_rejected(self):
        path = os.path.join(self.directory, f"rollback-progress-{TX}.json")
        target = os.path.join(self.temp.name, "target")
        with open(target, "w", encoding="utf-8") as handle:
            handle.write("{}")
        os.symlink(target, path)
        with self.assertRaises(FirewallRollbackProgressError):
            read_rollback_progress(
                self.directory, transaction_id=TX, expected_uid=self.uid
            )

    def test_apply_capable_or_unknown_phase_is_not_accepted(self):
        for phase in ("APPLY_STARTED", "APPLY_FINISHED", "ROLLBACK_VERIFIED"):
            record = {
                "schema": 1, "transaction_id": TX, "attempt_id": ATTEMPT,
                "phase": phase, "sequence": 1,
            }
            path = os.path.join(self.directory, f"rollback-progress-{TX}.json")
            envelope = {
                "record": record,
                "sha256": "0" * 64,
            }
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(envelope, handle)
            with self.assertRaises(FirewallRollbackProgressError):
                read_rollback_progress(
                    self.directory, transaction_id=TX, expected_uid=self.uid
                )
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
