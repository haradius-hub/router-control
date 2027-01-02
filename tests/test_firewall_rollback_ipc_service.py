"""Lifecycle tests for the systemd check-only rollback IPC entry point."""
from __future__ import annotations

import signal
import unittest
from unittest.mock import Mock, patch

from lib import firewall_rollback_ipc_service as service
from lib.firewall_rollback_ipc import FirewallRollbackIPCError


class FirewallRollbackIPCServiceTests(unittest.TestCase):
    def setUp(self):
        self.listener = Mock()
        self.acquire = Mock(return_value=self.listener)
        self.validate = Mock()
        self.serve = Mock(return_value=0)

    def test_uses_only_fixed_systemd_listener_and_storage_paths(self):
        result = service.run_service(
            environ={"LISTEN_PID": "123"},
            acquire_listener=self.acquire,
            validate_socket_path=self.validate,
            serve=self.serve,
        )
        self.assertEqual(result, 0)
        self.acquire.assert_called_once_with(
            expected_path=service.SOCKET_PATH,
            environ={"LISTEN_PID": "123"},
            expected_fd_name="rollback",
        )
        self.validate.assert_called_once_with(
            service.SOCKET_PATH,
            expected_uid=0,
            expected_gid=0,
            directory_mode=0o700,
            socket_mode=0o600,
        )
        kwargs = self.serve.call_args.kwargs
        self.assertIs(self.serve.call_args.args[0], self.listener)
        self.assertEqual(kwargs["snapshot_directory"], service.SNAPSHOT_DIRECTORY)
        self.assertEqual(kwargs["watchdog_directory"], service.WATCHDOG_DIRECTORY)
        self.assertEqual(kwargs["expected_uid"], 0)
        self.assertEqual(kwargs["expected_gid"], 0)
        self.assertTrue(self.listener.close.called)

    def test_closes_listener_when_socket_path_validation_fails(self):
        self.validate.side_effect = FirewallRollbackIPCError("unsafe socket")
        result = service.run_service(
            acquire_listener=self.acquire,
            validate_socket_path=self.validate,
            serve=self.serve,
        )
        self.assertEqual(result, 1)
        self.assertTrue(self.listener.close.called)
        self.serve.assert_not_called()

    def test_activation_failure_does_not_create_fallback_listener(self):
        self.acquire.side_effect = FirewallRollbackIPCError("no activation")
        result = service.run_service(
            acquire_listener=self.acquire,
            validate_socket_path=self.validate,
            serve=self.serve,
        )
        self.assertEqual(result, 1)
        self.acquire.assert_called_once()
        self.validate.assert_not_called()
        self.serve.assert_not_called()

    def test_listener_is_closed_when_server_loop_fails(self):
        self.serve.side_effect = RuntimeError("listener failed")
        result = service.run_service(
            acquire_listener=self.acquire,
            validate_socket_path=self.validate,
            serve=self.serve,
        )
        self.assertEqual(result, 1)
        self.assertTrue(self.listener.close.called)

    def test_signal_handlers_are_restored(self):
        original_term = object()
        original_int = object()
        with patch.object(service.signal, "signal") as signal_mock:
            signal_mock.side_effect = [original_term, original_int, None, None]
            result = service.run_service(
                acquire_listener=self.acquire,
                validate_socket_path=self.validate,
                serve=self.serve,
            )
        self.assertEqual(result, 0)
        self.assertEqual(
            [call.args[0] for call in signal_mock.call_args_list],
            [signal.SIGTERM, signal.SIGINT, signal.SIGTERM, signal.SIGINT],
        )
        self.assertIs(signal_mock.call_args_list[2].args[1], original_term)
        self.assertIs(signal_mock.call_args_list[3].args[1], original_int)


if __name__ == "__main__":
    unittest.main()
