import json
import os
import tempfile
import unittest
from unittest import mock

from lib.firewall_watchdog_store import (
    WatchdogJournalStoreError,
    decode_watchdog_journal,
    encode_watchdog_journal,
    read_watchdog_journal,
    write_watchdog_journal,
)

BOOT = "12345678-1234-5678-1234-567812345678"


def journal(**overrides):
    value = {
        "schema": 1,
        "transaction_id": "tx-store-001",
        "state": "PREPARED",
        "snapshot_id": "snapshot-store-001",
        "boot_id": BOOT,
        "created_at": 1000.0,
        "deadline_at": 1100.0,
        "last_transition_at": 1000.0,
        "reason": "prepared",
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


if __name__ == "__main__":
    unittest.main()
