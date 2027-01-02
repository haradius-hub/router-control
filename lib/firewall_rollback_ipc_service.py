"""systemd entry point for the check-only firewall rollback IPC endpoint.

The service accepts exactly one systemd-activated Unix stream listener. It
never creates a fallback socket and only dispatches the existing check-only
protocol. Firewall APPLY/ROLLBACK operations are not exposed.
"""
from __future__ import annotations

import signal
import sys
import threading
from typing import Any, Callable

from lib.firewall_rollback_ipc import (
    FirewallRollbackIPCError,
    acquire_systemd_unix_listener,
    serve_check_only_listener,
    validate_systemd_socket_path,
)

SOCKET_PATH = "/run/router-control/rollback.sock"
SNAPSHOT_DIRECTORY = "/var/lib/router-control/firewall-snapshots"
WATCHDOG_DIRECTORY = "/var/lib/router-control/firewall-watchdog"


def run_service(
    *,
    environ: Any = None,
    acquire_listener: Callable[..., Any] = acquire_systemd_unix_listener,
    validate_socket_path: Callable[..., None] = validate_systemd_socket_path,
    serve: Callable[..., int] = serve_check_only_listener,
) -> int:
    """Run the bounded check-only listener until systemd requests shutdown."""
    stop_event = threading.Event()
    listener = None
    previous_handlers: dict[int, Any] = {}

    def request_stop(_signum: int, _frame: Any) -> None:
        stop_event.set()

    try:
        for signum in (signal.SIGTERM, signal.SIGINT):
            previous_handlers[signum] = signal.signal(signum, request_stop)

        listener = acquire_listener(
            expected_path=SOCKET_PATH,
            environ=environ,
            expected_fd_name="rollback",
        )
        validate_socket_path(
            SOCKET_PATH,
            expected_uid=0,
            expected_gid=0,
            directory_mode=0o700,
            socket_mode=0o600,
        )
        serve(
            listener,
            snapshot_directory=SNAPSHOT_DIRECTORY,
            watchdog_directory=WATCHDOG_DIRECTORY,
            stop_event=stop_event,
            expected_uid=0,
            expected_gid=0,
        )
        return 0
    except (FirewallRollbackIPCError, OSError, RuntimeError, ValueError):
        print(
            "router-control rollback IPC: bezpečné spuštění nebo provoz služby selhal; "
            "check-only endpoint se ukončuje.",
            file=sys.stderr,
        )
        return 1
    finally:
        if listener is not None:
            try:
                listener.close()
            except OSError:
                pass
        for signum, previous in previous_handlers.items():
            try:
                signal.signal(signum, previous)
            except (OSError, RuntimeError, ValueError):
                pass


def main() -> int:
    return run_service()


if __name__ == "__main__":
    raise SystemExit(main())
