"""Process-wide serialization primitive for future firewall transactions.

This module only provides a secure kernel lock. It does not apply nftables,
change the watchdog journal, or claim that a complete transaction is serialized.
"""
from __future__ import annotations

import contextlib
import fcntl
import math
import os
import stat
import time
from collections.abc import Iterator

LOCK_FILENAME = ".router-control-transaction.lock"
MAX_LOCK_TIMEOUT = 30.0
DEFAULT_POLL_INTERVAL = 0.05


class FirewallTransactionLockError(RuntimeError):
    """The transaction lock could not be safely acquired or validated."""


def _open_lock_directory(directory: str, expected_uid: int) -> int:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    try:
        fd = os.open(directory, flags)
    except OSError as exc:
        raise FirewallTransactionLockError(
            f"Nelze bezpečně otevřít adresář transakčního zámku: {exc}"
        ) from exc
    info = os.fstat(fd)
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != expected_uid
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        os.close(fd)
        raise FirewallTransactionLockError(
            "Adresář transakčního zámku musí mít očekávaného vlastníka a práva 0700."
        )
    return fd


@contextlib.contextmanager
def firewall_transaction_lock(
    directory: str,
    *,
    expected_uid: int = 0,
    timeout: float = 0.0,
    poll_interval: float = DEFAULT_POLL_INTERVAL,
) -> Iterator[None]:
    """Hold one exclusive flock in a secured directory.

    A zero timeout is non-blocking. A positive timeout retries until its
    monotonic deadline. The persistent lock file is intentional: kernel flock
    ownership, not file existence, determines whether the lock is held.
    """
    if type(expected_uid) is not int or expected_uid < 0:
        raise FirewallTransactionLockError("Neplatné UID transakčního zámku.")
    if os.geteuid() != expected_uid:
        raise FirewallTransactionLockError(
            "Transakční zámek smí používat pouze očekávaný privilegovaný účet."
        )
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(float(timeout))
        or timeout < 0
        or timeout > MAX_LOCK_TIMEOUT
    ):
        raise FirewallTransactionLockError("Neplatný timeout transakčního zámku.")
    if (
        isinstance(poll_interval, bool)
        or not isinstance(poll_interval, (int, float))
        or not math.isfinite(float(poll_interval))
        or poll_interval <= 0
        or poll_interval > 1.0
    ):
        raise FirewallTransactionLockError("Neplatný interval čekání na zámek.")

    directory_fd = _open_lock_directory(directory, expected_uid)
    lock_fd = -1
    try:
        flags = (
            os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        )
        try:
            lock_fd = os.open(
                LOCK_FILENAME, flags, 0o600, dir_fd=directory_fd
            )
        except OSError as exc:
            raise FirewallTransactionLockError(
                f"Nelze bezpečně otevřít transakční zámek: {exc}"
            ) from exc

        os.fchmod(lock_fd, 0o600)
        lock_info = os.fstat(lock_fd)
        if (
            not stat.S_ISREG(lock_info.st_mode)
            or lock_info.st_uid != expected_uid
            or stat.S_IMODE(lock_info.st_mode) != 0o600
            or lock_info.st_nlink != 1
        ):
            raise FirewallTransactionLockError(
                "Soubor transakčního zámku má nebezpečný typ, vlastníka, práva nebo počet odkazů."
            )

        deadline = time.monotonic() + float(timeout)
        while True:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError as exc:
                if time.monotonic() >= deadline:
                    raise FirewallTransactionLockError(
                        "Firewallovou transakci právě provádí jiný proces."
                    ) from exc
                time.sleep(min(float(poll_interval), max(0.0, deadline - time.monotonic())))
            except OSError as exc:
                raise FirewallTransactionLockError(
                    f"Kernelový transakční zámek selhal: {exc}"
                ) from exc

        # Detect replacement of the directory entry while waiting/acquiring.
        try:
            path_info = os.stat(
                LOCK_FILENAME, dir_fd=directory_fd, follow_symlinks=False
            )
        except OSError as exc:
            raise FirewallTransactionLockError(
                "Soubor transakčního zámku během získávání zmizel."
            ) from exc
        if (
            not stat.S_ISREG(path_info.st_mode)
            or path_info.st_dev != lock_info.st_dev
            or path_info.st_ino != lock_info.st_ino
            or path_info.st_uid != expected_uid
            or stat.S_IMODE(path_info.st_mode) != 0o600
            or path_info.st_nlink != 1
        ):
            raise FirewallTransactionLockError(
                "Identita souboru transakčního zámku se během získávání změnila."
            )

        yield
    finally:
        if lock_fd >= 0:
            os.close(lock_fd)
        os.close(directory_fd)
