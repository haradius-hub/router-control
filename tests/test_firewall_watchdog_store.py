import fcntl
import json
import os
import tempfile
import unittest
from unittest import mock

from lib.firewall_transaction_lock import firewall_transaction_lock
from lib.firewall_watchdog_store import (
    WatchdogJournalStoreError,
    decode_watchdog_journal,
    encode_watchdog_journal,
    read_watchdog_journal,
    write_watchdog_journal,
    update_watchdog_journal,
    _update_watchdog_journal_with_transaction_lock_held,
)

BOOT = "12345678-1234-5678-1234-567812345678"


def journal(**overrides):
    value = {
        "schema": 2,
        "transaction_id": "tx-store-001",
        "state": "PREPARED",
        "snapshot_id": "snapshot-store-001",
        "boot_id": BOOT,
        "created_at": 1000.0,
        "deadline_at": 1100.0,
        "last_transition_at": 1000.0,
        "reason": "prepared",
        "fingerprint_evidence": None,
    }
    value.update(overrides)
    return value


class FirewallWatchdogStoreTests(unittest.TestCase):
    def test_encode_decode_round_trip(self):
        value = journal()
        self.assertEqual(decode_watchdog_journal(encode_watchdog_journal(value)), value)

    def test_invalid_journal_is_rejected_before_encoding(self):
        with self.assertRaises(WatchdogJournalStoreError):
            encode_watchdog_journal(journal(state="RUN_ANYTHING"))

    def test_tampering_is_rejected(self):
        envelope = json.loads(encode_watchdog_journal(journal()))
        envelope["journal"]["state"] = "COMMITTED"
        with self.assertRaises(WatchdogJournalStoreError):
            decode_watchdog_journal(json.dumps(envelope).encode("utf-8"))

    def test_duplicate_json_keys_are_rejected(self):
        data = b'{"journal":{},"journal":{},"sha256":"bad"}'
        with self.assertRaises(WatchdogJournalStoreError):
            decode_watchdog_journal(data)

    def test_malformed_and_oversized_data_are_rejected(self):
        with self.assertRaises(WatchdogJournalStoreError):
            decode_watchdog_journal(b"{")
        with self.assertRaises(WatchdogJournalStoreError):
            decode_watchdog_journal(b"x" * (64 * 1024 + 1))

    def test_create_and_read_secure_journal(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as directory:
            os.chmod(directory, 0o700)
            with mock.patch("os.geteuid", return_value=uid):
                path = write_watchdog_journal(
                    directory, "tx-store-001.json", journal(), expected_uid=uid
                )
                self.assertEqual(
                    read_watchdog_journal(
                        directory, "tx-store-001.json", expected_uid=uid
                    ),
                    journal(),
                )
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
            self.assertEqual(os.stat(path).st_uid, uid)

    def test_create_api_only_accepts_prepared_journal(self):
        uid = os.geteuid()
        evidence = {
            "schema": 1, "family": "inet", "table": "router_control_zones",
            "sha256": "a" * 64, "object_count": 2,
            "transaction_id": "tx-store-001",
            "snapshot_id": "snapshot-store-001",
            "boot_id": BOOT, "journal_schema": 2,
        }
        with tempfile.TemporaryDirectory() as directory:
            os.chmod(directory, 0o700)
            with mock.patch("os.geteuid", return_value=uid):
                with self.assertRaises(WatchdogJournalStoreError):
                    write_watchdog_journal(
                        directory, "journal.json",
                        journal(
                            state="ROLLBACK_REQUIRED",
                            reason="deadline_expired",
                            fingerprint_evidence=evidence,
                        ),
                        expected_uid=uid,
                    )
            self.assertFalse(os.path.exists(os.path.join(directory, "journal.json")))

    def test_existing_journal_is_never_overwritten(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as directory:
            os.chmod(directory, 0o700)
            with mock.patch("os.geteuid", return_value=uid):
                path = write_watchdog_journal(
                    directory, "journal.json", journal(), expected_uid=uid
                )
                before = open(path, "rb").read()
                with self.assertRaises(WatchdogJournalStoreError):
                    write_watchdog_journal(
                        directory,
                        "journal.json",
                        journal(state="COMMITTED", reason="confirmed"),
                        expected_uid=uid,
                    )
                self.assertEqual(open(path, "rb").read(), before)

    def test_insecure_directory_is_rejected(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as directory:
            os.chmod(directory, 0o755)
            with mock.patch("os.geteuid", return_value=uid):
                with self.assertRaises(WatchdogJournalStoreError):
                    write_watchdog_journal(
                        directory, "journal.json", journal(), expected_uid=uid
                    )

    def test_symlink_directory_is_rejected(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as parent:
            target = os.path.join(parent, "target")
            link = os.path.join(parent, "link")
            os.mkdir(target, 0o700)
            os.symlink(target, link)
            with mock.patch("os.geteuid", return_value=uid):
                with self.assertRaises(WatchdogJournalStoreError):
                    write_watchdog_journal(
                        link, "journal.json", journal(), expected_uid=uid
                    )

    def test_symlink_journal_is_rejected(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as directory:
            os.chmod(directory, 0o700)
            outside = os.path.join(directory, "outside")
            target = os.path.join(directory, "journal.json")
            with open(outside, "w", encoding="utf-8") as handle:
                handle.write("not a journal")
            os.chmod(outside, 0o600)
            os.symlink(outside, target)
            with mock.patch("os.geteuid", return_value=uid):
                with self.assertRaises(WatchdogJournalStoreError):
                    read_watchdog_journal(
                        directory, "journal.json", expected_uid=uid
                    )

    def test_path_traversal_is_rejected(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as directory:
            os.chmod(directory, 0o700)
            with mock.patch("os.geteuid", return_value=uid):
                for name in ("../outside", "/tmp/journal", "..", "a\\b"):
                    with self.subTest(name=name):
                        with self.assertRaises(WatchdogJournalStoreError):
                            write_watchdog_journal(
                                directory, name, journal(), expected_uid=uid
                            )

    def test_wrong_owner_is_rejected(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as directory:
            os.chmod(directory, 0o700)
            with mock.patch("os.geteuid", return_value=uid):
                write_watchdog_journal(
                    directory, "journal.json", journal(), expected_uid=uid
                )
                actual_fstat = os.fstat

                def wrong_owner(fd):
                    info = actual_fstat(fd)
                    return type("Stat", (), {
                        "st_mode": info.st_mode,
                        "st_uid": uid + 1,
                    })()

                with mock.patch(
                    "lib.firewall_watchdog_store.os.fstat", side_effect=wrong_owner
                ):
                    with self.assertRaises(WatchdogJournalStoreError):
                        read_watchdog_journal(
                            directory, "journal.json", expected_uid=uid
                        )


    def _create_transition_fixture(self, directory, uid):
        os.chmod(directory, 0o700)
        with mock.patch("os.geteuid", return_value=uid):
            write_watchdog_journal(
                directory, "journal.json", journal(), expected_uid=uid
            )

    def _create_rollback_fixture(self, directory, uid, final_state):
        self._create_transition_fixture(directory, uid)
        evidence = {
            "schema": 1, "family": "inet", "table": "router_control_zones",
            "sha256": "f" * 64, "object_count": 3,
            "transaction_id": "tx-store-001",
            "snapshot_id": "snapshot-store-001",
            "boot_id": BOOT, "journal_schema": 2,
        }
        fingerprint = {
            **{key: evidence[key] for key in (
                "schema", "family", "table", "sha256", "object_count"
            )},
            "application_allowed": False,
            "nftables_mutated": False,
        }
        with mock.patch("os.geteuid", return_value=uid):
            with firewall_transaction_lock(directory, expected_uid=uid):
                _update_watchdog_journal_with_transaction_lock_held(
                    directory, "journal.json",
                    expected_transaction_id="tx-store-001",
                    expected_state="PREPARED", new_state="ARMED",
                    reason="armed", now=1001.0,
                    fingerprint=fingerprint, expected_uid=uid,
                )
                _update_watchdog_journal_with_transaction_lock_held(
                    directory, "journal.json",
                    expected_transaction_id="tx-store-001",
                    expected_state="ARMED", new_state="ROLLBACK_REQUIRED",
                    reason="deadline_expired", now=1101.0,
                    expected_uid=uid,
                )
                if final_state == "ROLLING_BACK":
                    _update_watchdog_journal_with_transaction_lock_held(
                        directory, "journal.json",
                        expected_transaction_id="tx-store-001",
                        expected_state="ROLLBACK_REQUIRED",
                        new_state="ROLLING_BACK", reason="rollback_started",
                        now=1102.0, expected_uid=uid,
                    )

    def test_locked_atomic_transition_updates_state(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as directory:
            self._create_transition_fixture(directory, uid)
            with mock.patch("os.geteuid", return_value=uid):
                with firewall_transaction_lock(directory, expected_uid=uid):
                    updated = _update_watchdog_journal_with_transaction_lock_held(
                    directory, "journal.json",
                    expected_transaction_id="tx-store-001",
                    expected_state="PREPARED",
                    new_state="ARMED",
                    reason="armed",
                    now=1001.0,
                    fingerprint={
                        "schema": 1, "family": "inet", "table": "router_control_zones",
                        "sha256": "b" * 64, "object_count": 3,
                        "application_allowed": False, "nftables_mutated": False,
                    },
                    expected_uid=uid,
                )
                stored = read_watchdog_journal(
                    directory, "journal.json", expected_uid=uid
                )
            self.assertEqual(updated["state"], "ARMED")
            self.assertEqual(stored["state"], "ARMED")
            self.assertEqual(stored["reason"], "armed")
            self.assertEqual(stored["last_transition_at"], 1001.0)
            evidence = stored["fingerprint_evidence"]
            self.assertEqual(evidence["transaction_id"], "tx-store-001")
            self.assertEqual(evidence["snapshot_id"], "snapshot-store-001")
            self.assertEqual(evidence["boot_id"], BOOT)
            self.assertEqual(evidence["journal_schema"], 2)
            self.assertEqual(evidence["sha256"], "b" * 64)
            self.assertEqual(os.stat(os.path.join(directory, "journal.json")).st_mode & 0o777, 0o600)
            self.assertEqual(os.stat(os.path.join(directory, "journal.json.lock")).st_mode & 0o777, 0o600)

    def test_arm_without_fingerprint_is_rejected(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as directory:
            self._create_transition_fixture(directory, uid)
            with mock.patch("os.geteuid", return_value=uid):
                with self.assertRaises(WatchdogJournalStoreError):
                    update_watchdog_journal(
                        directory, "journal.json",
                        expected_transaction_id="tx-store-001",
                        expected_state="PREPARED", new_state="ARMED",
                        reason="armed", now=1001.0, expected_uid=uid,
                    )
            stored = read_watchdog_journal(directory, "journal.json", expected_uid=uid)
            self.assertEqual(stored["state"], "PREPARED")
            self.assertIsNone(stored["fingerprint_evidence"])

    def test_stale_state_and_wrong_transaction_are_rejected(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as directory:
            self._create_transition_fixture(directory, uid)
            with mock.patch("os.geteuid", return_value=uid):
                with self.assertRaises(WatchdogJournalStoreError):
                    update_watchdog_journal(
                        directory, "journal.json",
                        expected_transaction_id="another-transaction",
                        expected_state="PREPARED", new_state="ARMED",
                        reason="armed", now=1001.0, fingerprint={
                        "schema": 1, "family": "inet", "table": "router_control_zones",
                        "sha256": "b" * 64, "object_count": 3,
                        "application_allowed": False, "nftables_mutated": False,
                    }, expected_uid=uid,
                    )
                with self.assertRaises(WatchdogJournalStoreError):
                    update_watchdog_journal(
                        directory, "journal.json",
                        expected_transaction_id="tx-store-001",
                        expected_state="ARMED", new_state="COMMITTED",
                        reason="confirmed", now=1001.0, expected_uid=uid,
                    )
            self.assertEqual(
                read_watchdog_journal(directory, "journal.json", expected_uid=uid)["state"],
                "PREPARED",
            )

    def test_illegal_transition_and_backwards_time_are_rejected(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as directory:
            self._create_transition_fixture(directory, uid)
            with mock.patch("os.geteuid", return_value=uid):
                for args in (
                    dict(expected_state="PREPARED", new_state="COMMITTED", reason="confirmed", now=1001.0),
                    dict(expected_state="PREPARED", new_state="ARMED", reason="armed", now=999.0),
                ):
                    with self.subTest(args=args):
                        with self.assertRaises(WatchdogJournalStoreError):
                            update_watchdog_journal(
                                directory, "journal.json",
                                expected_transaction_id="tx-store-001",
                                expected_uid=uid, **args,
                            )
            self.assertEqual(
                read_watchdog_journal(directory, "journal.json", expected_uid=uid)["state"],
                "PREPARED",
            )

    def test_terminal_state_cannot_be_changed(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as directory:
            self._create_transition_fixture(directory, uid)
            with mock.patch("os.geteuid", return_value=uid):
                with firewall_transaction_lock(directory, expected_uid=uid):
                    _update_watchdog_journal_with_transaction_lock_held(
                        directory, "journal.json",
                    expected_transaction_id="tx-store-001",
                    expected_state="PREPARED", new_state="ARMED",
                    reason="armed", now=1001.0,
                    fingerprint={
                        "schema": 1, "family": "inet", "table": "router_control_zones",
                        "sha256": "c" * 64, "object_count": 2,
                        "application_allowed": False, "nftables_mutated": False,
                    },
                    expected_uid=uid,
                )
                update_watchdog_journal(
                    directory, "journal.json",
                    expected_transaction_id="tx-store-001",
                    expected_state="ARMED", new_state="COMMITTED",
                    reason="confirmed", now=1002.0, expected_uid=uid,
                )
                with self.assertRaises(WatchdogJournalStoreError):
                    update_watchdog_journal(
                        directory, "journal.json",
                        expected_transaction_id="tx-store-001",
                        expected_state="COMMITTED", new_state="ARMED",
                        reason="armed", now=1003.0, expected_uid=uid,
                    )

    def test_lock_symlink_and_insecure_lock_are_rejected(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as directory:
            self._create_transition_fixture(directory, uid)
            lock_path = os.path.join(directory, "journal.json.lock")
            os.symlink(os.path.join(directory, "missing"), lock_path)
            with mock.patch("os.geteuid", return_value=uid):
                with self.assertRaises(WatchdogJournalStoreError):
                    update_watchdog_journal(
                        directory, "journal.json",
                        expected_transaction_id="tx-store-001",
                        expected_state="PREPARED", new_state="ARMED",
                        reason="armed", now=1001.0, expected_uid=uid,
                    )
            os.unlink(lock_path)
            with open(lock_path, "w", encoding="utf-8"):
                pass
            os.chmod(lock_path, 0o644)
            with mock.patch("os.geteuid", return_value=uid):
                with self.assertRaises(WatchdogJournalStoreError):
                    update_watchdog_journal(
                        directory, "journal.json",
                        expected_transaction_id="tx-store-001",
                        expected_state="PREPARED", new_state="ARMED",
                        reason="armed", now=1001.0, expected_uid=uid,
                    )

    def test_busy_kernel_lock_refuses_transition(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as directory:
            self._create_transition_fixture(directory, uid)
            lock_path = os.path.join(directory, "journal.json.lock")
            lock_fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with mock.patch("os.geteuid", return_value=uid):
                    with self.assertRaises(WatchdogJournalStoreError):
                        update_watchdog_journal(
                            directory, "journal.json",
                            expected_transaction_id="tx-store-001",
                            expected_state="PREPARED", new_state="ARMED",
                            reason="armed", now=1001.0, expected_uid=uid,
                        )
                self.assertEqual(
                    read_watchdog_journal(directory, "journal.json", expected_uid=uid)["state"],
                    "PREPARED",
                )
            finally:
                os.close(lock_fd)


    def test_transition_refuses_when_transaction_lock_is_held_before_journal_lock(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as directory:
            self._create_transition_fixture(directory, uid)
            with mock.patch("os.geteuid", return_value=uid):
                with firewall_transaction_lock(directory, expected_uid=uid):
                    with self.assertRaises(WatchdogJournalStoreError):
                        update_watchdog_journal(
                            directory, "journal.json",
                            expected_transaction_id="tx-store-001",
                            expected_state="PREPARED", new_state="ARMED",
                            reason="armed", now=1001.0,
                            fingerprint={"schema": 1, "family": "inet", "table": "router_control_zones",
                                         "sha256": "d" * 64, "object_count": 2,
                                         "application_allowed": False, "nftables_mutated": False},
                            expected_uid=uid,
                        )
            self.assertFalse(os.path.exists(os.path.join(directory, "journal.json.lock")))
            self.assertEqual(read_watchdog_journal(directory, "journal.json", expected_uid=uid)["state"], "PREPARED")

    def test_successful_transition_creates_both_persistent_lock_files(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as directory:
            self._create_transition_fixture(directory, uid)
            with mock.patch("os.geteuid", return_value=uid):
                with firewall_transaction_lock(directory, expected_uid=uid):
                    _update_watchdog_journal_with_transaction_lock_held(
                    directory, "journal.json", expected_transaction_id="tx-store-001",
                    expected_state="PREPARED", new_state="ARMED", reason="armed", now=1001.0,
                    fingerprint={"schema": 1, "family": "inet", "table": "router_control_zones",
                                 "sha256": "e" * 64, "object_count": 2,
                                 "application_allowed": False, "nftables_mutated": False},
                    expected_uid=uid,
                )
            for name in (".router-control-transaction.lock", "journal.json.lock"):
                path = os.path.join(directory, name)
                self.assertTrue(os.path.isfile(path))
                self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)


    def test_public_api_rejects_rollback_worker_state_transitions(self):
        uid = os.geteuid()
        evidence = {
            "schema": 1, "family": "inet", "table": "router_control_zones",
            "sha256": "f" * 64, "object_count": 3,
            "transaction_id": "tx-store-001",
            "snapshot_id": "snapshot-store-001",
            "boot_id": BOOT, "journal_schema": 2,
        }
        cases = (
            ("ROLLBACK_REQUIRED", "deadline_expired", "ROLLING_BACK", "rollback_started", 1102.0),
            ("ROLLING_BACK", "rollback_started", "ROLLED_BACK", "rollback_verified", 1103.0),
        )
        for state, current_reason, new_state, new_reason, now in cases:
            with self.subTest(state=state), tempfile.TemporaryDirectory() as directory:
                os.chmod(directory, 0o700)
                self._create_rollback_fixture(directory, uid, state)
                with mock.patch("os.geteuid", return_value=uid):
                    with self.assertRaises(WatchdogJournalStoreError):
                        update_watchdog_journal(
                            directory, "journal.json",
                            expected_transaction_id="tx-store-001",
                            expected_state=state, new_state=new_state,
                            reason=new_reason, now=now, expected_uid=uid,
                        )
                    stored = read_watchdog_journal(
                        directory, "journal.json", expected_uid=uid
                    )
                self.assertEqual(stored["state"], state)
                self.assertEqual(stored["reason"], current_reason)

    def test_internal_locked_path_can_mark_verified_worker_start(self):
        uid = os.geteuid()
        evidence = {
            "schema": 1, "family": "inet", "table": "router_control_zones",
            "sha256": "f" * 64, "object_count": 3,
            "transaction_id": "tx-store-001",
            "snapshot_id": "snapshot-store-001",
            "boot_id": BOOT, "journal_schema": 2,
        }
        with tempfile.TemporaryDirectory() as directory:
            os.chmod(directory, 0o700)
            self._create_rollback_fixture(directory, uid, "ROLLBACK_REQUIRED")
            with mock.patch("os.geteuid", return_value=uid):
                with firewall_transaction_lock(directory, expected_uid=uid):
                    updated = _update_watchdog_journal_with_transaction_lock_held(
                        directory, "journal.json",
                        expected_transaction_id="tx-store-001",
                        expected_state="ROLLBACK_REQUIRED",
                        new_state="ROLLING_BACK", reason="rollback_started",
                        now=1102.0, expected_uid=uid,
                    )
                stored = read_watchdog_journal(
                    directory, "journal.json", expected_uid=uid
                )
            self.assertEqual(updated["state"], "ROLLING_BACK")
            self.assertEqual(stored["state"], "ROLLING_BACK")
            self.assertEqual(stored["reason"], "rollback_started")

    def test_create_refuses_when_transaction_lock_is_held(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as directory:
            os.chmod(directory, 0o700)
            with mock.patch("os.geteuid", return_value=uid):
                with firewall_transaction_lock(directory, expected_uid=uid):
                    with self.assertRaises(WatchdogJournalStoreError):
                        write_watchdog_journal(
                            directory, "journal.json", journal(), expected_uid=uid
                        )
            self.assertFalse(os.path.exists(os.path.join(directory, "journal.json")))
            self.assertEqual(
                os.listdir(directory), [".router-control-transaction.lock"]
            )

    def test_create_and_transition_share_transaction_lock(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as directory:
            os.chmod(directory, 0o700)
            with mock.patch("os.geteuid", return_value=uid):
                write_watchdog_journal(
                    directory, "journal.json", journal(), expected_uid=uid
                )
                with firewall_transaction_lock(directory, expected_uid=uid):
                    _update_watchdog_journal_with_transaction_lock_held(
                    directory, "journal.json",
                    expected_transaction_id="tx-store-001",
                    expected_state="PREPARED", new_state="ARMED",
                    reason="armed", now=1001.0,
                    fingerprint={
                        "schema": 1, "family": "inet", "table": "router_control_zones",
                        "sha256": "a" * 64, "object_count": 2,
                        "application_allowed": False, "nftables_mutated": False,
                    },
                    expected_uid=uid,
                )
            self.assertTrue(os.path.isfile(
                os.path.join(directory, ".router-control-transaction.lock")
            ))
            self.assertEqual(
                read_watchdog_journal(directory, "journal.json", expected_uid=uid)["state"],
                "ARMED",
            )


if __name__ == "__main__":
    unittest.main()
