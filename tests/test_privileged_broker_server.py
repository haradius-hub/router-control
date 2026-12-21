import json
import unittest
from unittest.mock import patch

from lib.privileged_broker_server import (
    MAX_REQUEST_BYTES, READ_ONLY_ACTIONS, peer_uid, process_request,
)


class BrokerTransportPolicyTests(unittest.TestCase):
    def test_only_metrics_is_exposed_in_first_phase(self):
        self.assertEqual(READ_ONLY_ACTIONS, frozenset({"metrics"}))

    def test_authorized_metrics_request_returns_metrics(self):
        with patch("lib.privileged_broker_server.authorize_action",
                   return_value={"authorized": True}):
            result = process_request(b'{"action":"metrics"}', 1001,
                                     metrics_provider=lambda: "router_control_up 1\\n")
        self.assertTrue(result["ok"])
        self.assertEqual(result["result"], "router_control_up 1\\n")

    def test_denied_peer_cannot_read_metrics(self):
        with patch("lib.privileged_broker_server.authorize_action",
                   return_value={"authorized": False}):
            result = process_request(b'{"action":"metrics"}', 1001)
        self.assertEqual(result, {"ok": False, "error": "permission_denied"})

    def test_mutating_and_unimplemented_actions_are_rejected(self):
        for action in ("restore_backup", "manage_network", "shell", "status"):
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
        fake = unittest.mock.Mock()
        fake.getsockopt.return_value = __import__("struct").pack("3i", 123, 1001, 100)
        self.assertEqual(peer_uid(fake), 1001)
        fake.getsockopt.assert_called_once()


if __name__ == "__main__":
    unittest.main()
