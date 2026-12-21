import json
import socket
import struct
import threading
import unittest
from unittest.mock import Mock, patch

from lib.privileged_broker_server import (
    MAX_REQUEST_BYTES, READ_ONLY_ACTIONS, handle_client, peer_uid, process_request,
)


class BrokerTransportPolicyTests(unittest.TestCase):
    def test_only_metrics_is_exposed_in_first_phase(self):
        self.assertEqual(READ_ONLY_ACTIONS, frozenset({"metrics", "status", "diagnostics"}))

    def test_authorized_metrics_request_returns_metrics(self):
        with patch("lib.privileged_broker_server.authorize_action",
                   return_value={"authorized": True}):
            result = process_request(b'{"action":"metrics"}', 1001,
                                     metrics_provider=lambda: "router_control_up 1\n")
        self.assertTrue(result["ok"])
        self.assertEqual(result["result"], "router_control_up 1\n")

    def test_authorized_status_and_diagnostics_are_read_only(self):
        with patch("lib.privileged_broker_server.authorize_action", return_value={"authorized": True}):
            status = process_request(b'{"action":"status"}', 1001, status_provider=lambda: "snapshot")
            diag = process_request(b'{"action":"diagnostics"}', 1001, diagnostics_provider=lambda: "routes")
        self.assertEqual(status, {"ok": True, "result": "snapshot"})
        self.assertEqual(diag, {"ok": True, "result": "routes"})

    def test_denied_peer_cannot_read_metrics(self):
        with patch("lib.privileged_broker_server.authorize_action",
                   return_value={"authorized": False}):
            result = process_request(b'{"action":"metrics"}', 1001)
        self.assertEqual(result, {"ok": False, "error": "permission_denied"})

    def test_mutating_and_unimplemented_actions_are_rejected(self):
        for action in ("restore_backup", "manage_network", "shell", "create_backup"):
            with self.subTest(action=action):
                result = process_request(json.dumps({"action": action}).encode(), 0)
                self.assertEqual(result, {"ok": False, "error": "action_not_available"})

    def test_invalid_json_and_shape_are_rejected(self):
        self.assertEqual(process_request(b"{", 0), {"ok": False, "error": "invalid_json"})
        self.assertEqual(process_request(b'{"action":"metrics","uid":0}', 0),
                         {"ok": False, "error": "invalid_request"})
        self.assertEqual(process_request(b'[]', 0), {"ok": False, "error": "invalid_request"})

    def test_request_size_is_bounded(self):
        self.assertEqual(process_request(b"x" * (MAX_REQUEST_BYTES + 1), 0),
                         {"ok": False, "error": "invalid_request_size"})
        self.assertEqual(process_request(b"", 0),
                         {"ok": False, "error": "invalid_request_size"})

    def test_metrics_failure_does_not_leak_exception(self):
        with patch("lib.privileged_broker_server.authorize_action",
                   return_value={"authorized": True}):
            result = process_request(b'{"action":"metrics"}', 0,
                                     metrics_provider=lambda: (_ for _ in ()).throw(RuntimeError("secret")))
        self.assertEqual(result, {"ok": False, "error": "operation_failed"})

    def test_peer_uid_comes_from_kernel_socket_option(self):
        fake = Mock()
        fake.getsockopt.return_value = struct.pack("3i", 123, 1001, 100)
        self.assertEqual(peer_uid(fake), 1001)
        fake.getsockopt.assert_called_once()


    def test_real_socketpair_round_trip_uses_kernel_peer_credentials(self):
        server_side, client_side = socket.socketpair()
        try:
            with patch("lib.privileged_broker_server.authorize_action",
                       return_value={"authorized": True}) as authorize:
                worker = threading.Thread(
                    target=handle_client,
                    args=(server_side,),
                    kwargs={"metrics_provider": lambda: "router_control_up 1\n"},
                )
                worker.start()
                client_side.sendall(b'{"action":"metrics"}\n')
                response = bytearray()
                while b"\n" not in response:
                    chunk = client_side.recv(4096)
                    if not chunk:
                        break
                    response.extend(chunk)
                worker.join(timeout=3)
                self.assertFalse(worker.is_alive())
                parsed = json.loads(response.decode("utf-8"))
                self.assertEqual(parsed, {"ok": True, "result": "router_control_up 1\n"})
                authorize.assert_called_once()
                self.assertEqual(authorize.call_args.kwargs["uid"], __import__("os").getuid())
        finally:
            server_side.close()
            client_side.close()

    def test_real_socket_rejects_bad_line_framing(self):
        server_side, client_side = socket.socketpair()
        try:
            worker = threading.Thread(target=handle_client, args=(server_side,))
            worker.start()
            client_side.sendall(b'{"action":"metrics"}\n{"action":"metrics"}\n')
            response = bytearray()
            while b"\n" not in response:
                chunk = client_side.recv(4096)
                if not chunk:
                    break
                response.extend(chunk)
            worker.join(timeout=3)
            self.assertEqual(json.loads(response.decode("utf-8")),
                             {"ok": False, "error": "invalid_request"})
        finally:
            server_side.close()
            client_side.close()


if __name__ == "__main__":
    unittest.main()
