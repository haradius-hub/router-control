"""Tests for the strict, bounded check-only rollback IPC request decoder."""
from __future__ import annotations

import unittest

from lib.firewall_rollback_ipc import (
    MAX_REQUEST_BYTES,
    FirewallRollbackIPCError,
    decode_check_request,
    decode_check_response,
    encode_check_response,
    decode_ipc_frame,
    encode_ipc_frame,
)

TX = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"


class FirewallRollbackIPCTests(unittest.TestCase):
    def test_decodes_exact_check_only_request(self):
        result = decode_check_request(
            ('{"schema":1,"operation":"check_only","transaction_id":"' + TX + '"}').encode()
        )
        self.assertEqual(result, {
            "schema": 1, "operation": "check_only", "transaction_id": TX,
        })

    def test_rejects_empty_or_non_bytes_payload(self):
        for payload in (b"", "", None, 123):
            with self.subTest(payload=payload):
                with self.assertRaises(FirewallRollbackIPCError):
                    decode_check_request(payload)

    def test_rejects_oversized_payload(self):
        with self.assertRaises(FirewallRollbackIPCError):
            decode_check_request(b" " * (MAX_REQUEST_BYTES + 1))

    def test_rejects_invalid_utf8_and_invalid_json(self):
        for payload in (b"\xff", b"{", b"[]"):
            with self.subTest(payload=payload):
                with self.assertRaises(FirewallRollbackIPCError):
                    decode_check_request(payload)

    def test_rejects_duplicate_keys(self):
        payload = (
            '{"schema":1,"schema":1,"operation":"check_only",'
            '"transaction_id":"' + TX + '"}'
        ).encode()
        with self.assertRaises(FirewallRollbackIPCError):
            decode_check_request(payload)

    def test_rejects_unknown_or_missing_fields(self):
        values = (
            '{"schema":1,"operation":"check_only","transaction_id":"' + TX +
            '","command":"nft"}',
            '{"schema":1,"operation":"check_only"}',
        )
        for value in values:
            with self.subTest(value=value):
                with self.assertRaises(FirewallRollbackIPCError):
                    decode_check_request(value.encode())

    def test_rejects_boolean_or_unsupported_schema(self):
        for schema in ("true", "2", "1.0"):
            payload = (
                '{"schema":' + schema + ',"operation":"check_only",'
                '"transaction_id":"' + TX + '"}'
            ).encode()
            with self.subTest(schema=schema):
                with self.assertRaises(FirewallRollbackIPCError):
                    decode_check_request(payload)

    def test_rejects_mutating_or_unknown_operation(self):
        for operation in ("apply", "rollback", "check", ""):
            payload = (
                '{"schema":1,"operation":"' + operation +
                '","transaction_id":"' + TX + '"}'
            ).encode()
            with self.subTest(operation=operation):
                with self.assertRaises(FirewallRollbackIPCError):
                    decode_check_request(payload)

    def test_rejects_noncanonical_or_invalid_transaction_id(self):
        for transaction_id in ("../bad", TX.upper(), "not-a-uuid"):
            payload = (
                '{"schema":1,"operation":"check_only","transaction_id":"' +
                transaction_id + '"}'
            ).encode()
            with self.subTest(transaction_id=transaction_id):
                with self.assertRaises(FirewallRollbackIPCError):
                    decode_check_request(payload)

    def test_response_round_trip_contains_only_minimal_fields(self):
        for status in ("verified", "failed_locked"):
            payload = encode_check_response(TX, status=status)
            self.assertEqual(decode_check_response(payload), {
                "schema": 1, "operation": "check_only_result",
                "transaction_id": TX, "status": status,
            })

    def test_response_rejects_unknown_fields_and_status(self):
        values = (
            '{"schema":1,"operation":"check_only_result","transaction_id":"' + TX +
            '","status":"verified","details":"secret"}',
            '{"schema":1,"operation":"check_only_result","transaction_id":"' + TX +
            '","status":"apply"}',
        )
        for value in values:
            with self.subTest(value=value):
                with self.assertRaises(FirewallRollbackIPCError):
                    decode_check_response(value.encode())

    def test_response_rejects_duplicate_keys_and_invalid_schema(self):
        values = (
            '{"schema":1,"schema":1,"operation":"check_only_result","transaction_id":"' +
            TX + '","status":"verified"}',
            '{"schema":true,"operation":"check_only_result","transaction_id":"' +
            TX + '","status":"verified"}',
        )
        for value in values:
            with self.subTest(value=value):
                with self.assertRaises(FirewallRollbackIPCError):
                    decode_check_response(value.encode())

    def test_response_rejects_invalid_transaction_id(self):
        with self.assertRaises(FirewallRollbackIPCError):
            encode_check_response("../invalid", status="verified")
        with self.assertRaises(FirewallRollbackIPCError):
            encode_check_response(TX, status=[])
        with self.assertRaises(FirewallRollbackIPCError):
            decode_check_response(
                b'{"schema":1,"operation":"check_only_result",'
                b'"transaction_id":"../invalid","status":"verified"}'
            )


    def test_ipc_frame_round_trip(self):
        payload = ('{"schema":1,"operation":"check_only","transaction_id":"' + TX + '"}').encode()
        frame = encode_ipc_frame(payload)
        self.assertEqual(int.from_bytes(frame[:4], "big"), len(payload))
        self.assertEqual(decode_ipc_frame(frame), payload)
        self.assertEqual(decode_check_request(decode_ipc_frame(frame))["transaction_id"], TX)

    def test_ipc_frame_rejects_empty_nonbytes_and_bad_header(self):
        for value in (b"", bytes([0, 0]), "frame", None):
            with self.subTest(value=value):
                with self.assertRaises(FirewallRollbackIPCError):
                    decode_ipc_frame(value)
        for value in (bytes([0, 0, 0, 0]), (MAX_REQUEST_BYTES + 1).to_bytes(4, "big") + b"x"):
            with self.subTest(value=value):
                with self.assertRaises(FirewallRollbackIPCError):
                    decode_ipc_frame(value)

    def test_ipc_frame_rejects_truncation_and_trailing_bytes(self):
        for frame in (bytes([0, 0, 0, 3]) + b"ab", bytes([0, 0, 0, 1]) + b"ab"):
            with self.subTest(frame=frame):
                with self.assertRaises(FirewallRollbackIPCError):
                    decode_ipc_frame(frame)
        with self.assertRaises(FirewallRollbackIPCError):
            encode_ipc_frame(b"")
        with self.assertRaises(FirewallRollbackIPCError):
            encode_ipc_frame(b"x" * (MAX_REQUEST_BYTES + 1))


    def test_authorize_unix_peer_accepts_exact_uid_and_optional_gid(self):
        from lib.firewall_rollback_ipc import authorize_unix_peer
        credentials = {"pid": 123, "uid": 1001, "gid": 1002}
        self.assertEqual(authorize_unix_peer(credentials, expected_uid=1001), credentials)
        self.assertEqual(
            authorize_unix_peer(credentials, expected_uid=1001, expected_gid=1002),
            credentials,
        )

    def test_authorize_unix_peer_rejects_mismatch_and_malformed_values(self):
        from lib.firewall_rollback_ipc import authorize_unix_peer
        credentials = {"pid": 123, "uid": 1001, "gid": 1002}
        for kwargs in (
            {"expected_uid": 1003},
            {"expected_uid": 1001, "expected_gid": 1003},
            {"expected_uid": True},
        ):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(FirewallRollbackIPCError):
                    authorize_unix_peer(credentials, **kwargs)
        for malformed in (
            {"pid": 0, "uid": 1001, "gid": 1002},
            {"pid": 123, "uid": True, "gid": 1002},
            {"pid": 123, "uid": 1001, "gid": 1002, "extra": 1},
            None,
        ):
            with self.subTest(malformed=malformed):
                with self.assertRaises(FirewallRollbackIPCError):
                    authorize_unix_peer(malformed, expected_uid=1001)

    def test_read_unix_peer_credentials_uses_kernel_so_peercred(self):
        import socket
        import struct
        from unittest.mock import Mock
        from lib.firewall_rollback_ipc import read_unix_peer_credentials
        fake = Mock()
        fake.getsockopt.return_value = struct.pack("3i", 321, 1001, 1002)
        result = read_unix_peer_credentials(fake)
        self.assertEqual(result, {"pid": 321, "uid": 1001, "gid": 1002})
        fake.getsockopt.assert_called_once_with(
            socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")
        )

    def test_read_unix_peer_credentials_rejects_malformed_kernel_data(self):
        from unittest.mock import Mock
        from lib.firewall_rollback_ipc import read_unix_peer_credentials
        fake = Mock()
        fake.getsockopt.return_value = b"short"
        with self.assertRaises(FirewallRollbackIPCError):
            read_unix_peer_credentials(fake)
        fake.getsockopt.side_effect = OSError("denied")
        with self.assertRaises(FirewallRollbackIPCError):
            read_unix_peer_credentials(fake)

    def test_rejects_non_finite_json_constants(self):
        payload = (
            '{"schema":1,"operation":"check_only","transaction_id":"' + TX +
            '","extra":NaN}'
        ).encode()
        with self.assertRaises(FirewallRollbackIPCError):
            decode_check_request(payload)


    def test_receive_ipc_frame_handles_partial_reads(self):
        from lib.firewall_rollback_ipc import receive_ipc_frame
        payload = b"bounded-payload"
        frame = encode_ipc_frame(payload)
        class PartialReader:
            def __init__(self, data):
                self.data = data
            def recv(self, size):
                count = min(size, 2)
                chunk, self.data = self.data[:count], self.data[count:]
                return chunk
        self.assertEqual(receive_ipc_frame(PartialReader(frame)), payload)

    def test_receive_ipc_frame_rejects_eof_and_invalid_length(self):
        from lib.firewall_rollback_ipc import receive_ipc_frame
        class Reader:
            def __init__(self, data):
                self.data = data
            def recv(self, size):
                chunk, self.data = self.data[:size], self.data[size:]
                return chunk
        for frame in (b"\\x00\\x00", b"\\x00\\x00\\x00\\x00",
                      (MAX_REQUEST_BYTES + 1).to_bytes(4, "big")):
            with self.subTest(frame=frame):
                with self.assertRaises(FirewallRollbackIPCError):
                    receive_ipc_frame(Reader(frame))

    def test_receive_ipc_frame_wraps_socket_errors(self):
        from lib.firewall_rollback_ipc import receive_ipc_frame
        class BrokenReader:
            def recv(self, size):
                raise OSError("closed")
        with self.assertRaises(FirewallRollbackIPCError):
            receive_ipc_frame(BrokenReader())

    def test_send_ipc_frame_handles_partial_writes(self):
        from lib.firewall_rollback_ipc import send_ipc_frame
        class PartialWriter:
            def __init__(self):
                self.data = bytearray()
            def send(self, view):
                count = min(3, len(view))
                self.data.extend(view[:count])
                return count
        writer = PartialWriter()
        payload = b"partial-write-safe"
        send_ipc_frame(writer, payload)
        self.assertEqual(bytes(writer.data), encode_ipc_frame(payload))

    def test_send_ipc_frame_rejects_zero_write_and_socket_errors(self):
        from lib.firewall_rollback_ipc import send_ipc_frame
        class ZeroWriter:
            def send(self, view):
                return 0
        class BrokenWriter:
            def send(self, view):
                raise OSError("closed")
        for writer in (ZeroWriter(), BrokenWriter()):
            with self.subTest(writer=type(writer).__name__):
                with self.assertRaises(FirewallRollbackIPCError):
                    send_ipc_frame(writer, b"payload")


    def test_real_unix_socketpair_stream_round_trip_and_peer_identity(self):
        import socket
        from lib.firewall_rollback_ipc import (
            receive_ipc_frame, send_ipc_frame, read_unix_peer_credentials,
        )
        left, right = socket.socketpair()
        try:
            left.settimeout(1.0)
            right.settimeout(1.0)
            payload = b'{"schema":1,"operation":"check_only","transaction_id":"' + TX.encode() + b'"}'
            send_ipc_frame(left, payload)
            self.assertEqual(receive_ipc_frame(right), payload)
            credentials = read_unix_peer_credentials(right)
            self.assertGreater(credentials["pid"], 0)
            self.assertGreaterEqual(credentials["uid"], 0)
            self.assertGreaterEqual(credentials["gid"], 0)
        finally:
            left.close()
            right.close()


if __name__ == "__main__":
    unittest.main()
