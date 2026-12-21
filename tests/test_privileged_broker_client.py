import json
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from lib.privileged_broker_client import (
    BrokerClientError, request,
)


class BrokerClientTests(unittest.TestCase):
    def _serve_once(self, path, payload):
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(str(path))
        server.listen(1)

        def worker():
            with server:
                conn, _ = server.accept()
                with conn:
                    conn.recv(4096)
                    conn.sendall(payload)

        thread = threading.Thread(target=worker)
        thread.start()
        return thread

    def test_metrics_round_trip(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "broker.sock"
            thread = self._serve_once(
                path, b'{"ok":true,"result":"router_control_up 1\\n"}\n'
            )
            with patch("lib.privileged_broker_client._validate_socket"):
                result = request("metrics", socket_path=str(path))
            thread.join(timeout=2)
            self.assertEqual(result, {"ok": True, "result": "router_control_up 1\n"})

    def test_server_error_is_returned_as_structured_result(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "broker.sock"
            thread = self._serve_once(path, b'{"ok":false,"error":"permission_denied"}\n')
            with patch("lib.privileged_broker_client._validate_socket"):
                result = request("metrics", socket_path=str(path))
            thread.join(timeout=2)
            self.assertEqual(result, {"ok": False, "error": "permission_denied"})

    def test_rejects_unsupported_action_before_connecting(self):
        for action in ("manage_network", [], None):
            with self.subTest(action=action):
                with self.assertRaises(BrokerClientError):
                    request(action, socket_path="/does/not/exist")

    def test_rejects_multiple_response_frames(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "broker.sock"
            thread = self._serve_once(
                path, b'{"ok":true,"result":"x"}\n{"ok":true,"result":"y"}\n'
            )
            with patch("lib.privileged_broker_client._validate_socket"):
                with self.assertRaisesRegex(BrokerClientError, "rámování"):
                    request("metrics", socket_path=str(path))
            thread.join(timeout=2)

    def test_rejects_invalid_json(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "broker.sock"
            thread = self._serve_once(path, b'not-json\n')
            with patch("lib.privileged_broker_client._validate_socket"):
                with self.assertRaisesRegex(BrokerClientError, "JSON"):
                    request("metrics", socket_path=str(path))
            thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
