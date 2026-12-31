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
        for value in (b"", b"\\x00\\x00", "frame", None):
            with self.subTest(value=value):
                with self.assertRaises(FirewallRollbackIPCError):
                    decode_ipc_frame(value)
        for value in (b"\\x00\\x00\\x00\\x00", (MAX_REQUEST_BYTES + 1).to_bytes(4, "big") + b"x"):
            with self.subTest(value=value):
                with self.assertRaises(FirewallRollbackIPCError):
                    decode_ipc_frame(value)

    def test_ipc_frame_rejects_truncation_and_trailing_bytes(self):
        for frame in (b"\\x00\\x00\\x00\\x03ab", b"\\x00\\x00\\x00\\x01ab"):
            with self.subTest(frame=frame):
                with self.assertRaises(FirewallRollbackIPCError):
                    decode_ipc_frame(frame)
        with self.assertRaises(FirewallRollbackIPCError):
            encode_ipc_frame(b"" )
        with self.assertRaises(FirewallRollbackIPCError):
            encode_ipc_frame(b"x" * (MAX_REQUEST_BYTES + 1))

    def test_rejects_non_finite_json_constants(self):
        payload = (
            '{"schema":1,"operation":"check_only","transaction_id":"' + TX +
            '","extra":NaN}'
        ).encode()
        with self.assertRaises(FirewallRollbackIPCError):
            decode_check_request(payload)


if __name__ == "__main__":
    unittest.main()
