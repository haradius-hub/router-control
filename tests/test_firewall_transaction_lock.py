import multiprocessing
import os
import stat
import tempfile
import time
import unittest

from lib.firewall_transaction_lock import (
    LOCK_FILENAME,
    FirewallTransactionLockError,
    firewall_transaction_lock,
)


def _hold_lock(directory, ready, release):
    with firewall_transaction_lock(directory, expected_uid=os.geteuid()):
        ready.set()
        release.wait(5)


class FirewallTransactionLockTests(unittest.TestCase):
    def _directory(self, root):
        path = os.path.join(root, "watchdog")
        os.mkdir(path, 0o700)
        return path

    def test_lock_is_created_securely_and_released_on_context_exit(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as root:
            directory = self._directory(root)
            with firewall_transaction_lock(directory, expected_uid=uid):
                path = os.path.join(directory, LOCK_FILENAME)
                info = os.stat(path, follow_symlinks=False)
                self.assertTrue(stat.S_ISREG(info.st_mode))
                self.assertEqual(info.st_uid, uid)
                self.assertEqual(stat.S_IMODE(info.st_mode), 0o600)
                with self.assertRaises(FirewallTransactionLockError):
                    with firewall_transaction_lock(directory, expected_uid=uid):
                        self.fail("Druhý zámek nesmí být získán.")
            with firewall_transaction_lock(directory, expected_uid=uid):
                pass

    def test_second_process_observes_contention_and_can_acquire_after_release(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as root:
            directory = self._directory(root)
            context = multiprocessing.get_context("fork")
            ready = context.Event()
            release = context.Event()
            process = context.Process(
                target=_hold_lock, args=(directory, ready, release)
            )
            process.start()
            try:
                self.assertTrue(ready.wait(3))
                with self.assertRaises(FirewallTransactionLockError):
                    with firewall_transaction_lock(
                        directory, expected_uid=uid, timeout=0
                    ):
                        self.fail("Současný proces nesmí získat obsazený zámek.")
            finally:
                release.set()
                process.join(3)
                if process.is_alive():
                    process.terminate()
                    process.join(3)
            self.assertEqual(process.exitcode, 0)
            with firewall_transaction_lock(directory, expected_uid=uid):
                pass

    def test_timeout_waits_then_fails_closed(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as root:
            directory = self._directory(root)
            context = multiprocessing.get_context("fork")
            ready = context.Event()
            release = context.Event()
            process = context.Process(
                target=_hold_lock, args=(directory, ready, release)
            )
            process.start()
            try:
                self.assertTrue(ready.wait(3))
                started = time.monotonic()
                with self.assertRaises(FirewallTransactionLockError):
                    with firewall_transaction_lock(
                        directory, expected_uid=uid,
                        timeout=0.15, poll_interval=0.02,
                    ):
                        self.fail("Timeout nesmí pokračovat bez zámku.")
                self.assertGreaterEqual(time.monotonic() - started, 0.12)
            finally:
                release.set()
                process.join(3)
                if process.is_alive():
                    process.terminate()
                    process.join(3)

    def test_symlink_lock_is_rejected(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as root:
            directory = self._directory(root)
            target = os.path.join(root, "target")
            open(target, "w", encoding="utf-8").close()
            os.symlink(target, os.path.join(directory, LOCK_FILENAME))
            with self.assertRaises(FirewallTransactionLockError):
                with firewall_transaction_lock(directory, expected_uid=uid):
                    pass

    def test_insecure_existing_lock_permissions_are_rejected(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as root:
            directory = self._directory(root)
            path = os.path.join(directory, LOCK_FILENAME)
            open(path, "w", encoding="utf-8").close()
            os.chmod(path, 0o644)
            with self.assertRaises(FirewallTransactionLockError):
                with firewall_transaction_lock(directory, expected_uid=uid):
                    pass

    def test_hard_linked_lock_is_rejected(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as root:
            directory = self._directory(root)
            path = os.path.join(directory, LOCK_FILENAME)
            target = os.path.join(root, "other")
            open(path, "w", encoding="utf-8").close()
            os.chmod(path, 0o600)
            os.link(path, target)
            with self.assertRaises(FirewallTransactionLockError):
                with firewall_transaction_lock(directory, expected_uid=uid):
                    pass

    def test_directory_owner_and_mode_are_checked(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as root:
            directory = self._directory(root)
            os.chmod(directory, 0o755)
            with self.assertRaises(FirewallTransactionLockError):
                with firewall_transaction_lock(directory, expected_uid=uid):
                    pass

    def test_invalid_uid_timeout_and_poll_interval_are_rejected(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as root:
            directory = self._directory(root)
            for kwargs in (
                {"expected_uid": uid + 1},
                {"expected_uid": True},
                {"timeout": -1},
                {"timeout": float("inf")},
                {"timeout": 31},
                {"poll_interval": 0},
                {"poll_interval": 2},
            ):
                with self.subTest(kwargs=kwargs):
                    args = {"expected_uid": uid}
                    args.update(kwargs)
                    with self.assertRaises(FirewallTransactionLockError):
                        with firewall_transaction_lock(directory, **args):
                            pass

    def test_kernel_releases_lock_after_holder_process_exits(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as root:
            directory = self._directory(root)
            context = multiprocessing.get_context("fork")
            ready = context.Event()
            release = context.Event()
            process = context.Process(
                target=_hold_lock, args=(directory, ready, release)
            )
            process.start()
            self.assertTrue(ready.wait(3))
            process.terminate()
            process.join(3)
            self.assertFalse(process.is_alive())
            with firewall_transaction_lock(directory, expected_uid=uid):
                pass


if __name__ == "__main__":
    unittest.main()
