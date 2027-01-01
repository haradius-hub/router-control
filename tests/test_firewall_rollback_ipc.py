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


    def test_check_only_connection_handles_one_authenticated_request(self):
        import os
        import socket
        import threading
        from lib.firewall_rollback_ipc import (
            handle_check_only_connection, receive_ipc_frame, decode_check_response,
            send_ipc_frame,
        )
        left, right = socket.socketpair()
        errors = []
        calls = []
        def worker(snapshot_dir, watchdog_dir, *, transaction_id, expected_uid):
            calls.append((snapshot_dir, watchdog_dir, transaction_id, expected_uid))
            return {
                "transaction_id": transaction_id,
                "worker_mode": "check_only",
                "progress_phase": "CHECK_ONLY_VERIFIED",
                "preflight_verified": True,
                "journal_changed": False,
                "nftables_mutated": False,
                "rollback_allowed": False,
                "application_allowed": False,
                "worker_ready": False,
            }
        def serve():
            try:
                handle_check_only_connection(
                    right, snapshot_directory="/fixed/snapshots",
                    watchdog_directory="/fixed/watchdog",
                    expected_uid=os.geteuid(), expected_gid=os.getegid(),
                    timeout=1.0, worker=worker,
                )
            except Exception as exc:
                errors.append(exc)
            finally:
                right.close()
        thread = threading.Thread(target=serve)
        try:
            thread.start()
            request = (
                '{"schema":1,"operation":"check_only","transaction_id":"' + TX + '"}'
            ).encode()
            send_ipc_frame(left, request)
            response = decode_check_response(receive_ipc_frame(left))
            thread.join(2.0)
            self.assertFalse(thread.is_alive())
            self.assertEqual(errors, [])
            self.assertEqual(response["status"], "verified")
            self.assertEqual(response["transaction_id"], TX)
            self.assertEqual(calls, [(
                "/fixed/snapshots", "/fixed/watchdog", TX, os.geteuid()
            )])
        finally:
            left.close()
            right.close()
            if thread.is_alive():
                thread.join(1.0)

    def test_default_worker_uses_isolated_process_supervisor(self):
        import os
        import socket
        import threading
        from unittest.mock import patch
        from lib.firewall_rollback_ipc import (
            handle_check_only_connection, send_ipc_frame,
            receive_ipc_frame, decode_check_response,
        )

        left, right = socket.socketpair()
        errors = []
        calls = []
        report = {
            "transaction_id": TX,
            "worker_mode": "check_only",
            "progress_phase": "CHECK_ONLY_VERIFIED",
            "preflight_verified": True,
            "journal_changed": False,
            "nftables_mutated": False,
            "rollback_allowed": False,
            "application_allowed": False,
            "worker_ready": False,
        }

        def serve():
            try:
                handle_check_only_connection(
                    right,
                    snapshot_directory="/fixed/snapshots",
                    watchdog_directory="/fixed/watchdog",
                    expected_uid=os.geteuid(),
                    expected_gid=os.getegid(),
                    timeout=1.0,
                )
            except Exception as exc:
                errors.append(exc)
            finally:
                right.close()

        thread = threading.Thread(target=serve)
        try:
            with patch(
                "lib.firewall_rollback_supervisor.run_isolated_firewall_rollback_worker_check",
                side_effect=lambda *args, **kwargs: calls.append((args, kwargs)) or report,
            ):
                thread.start()
                request = ('{"schema":1,"operation":"check_only","transaction_id":"' + TX + '"}').encode()
                send_ipc_frame(left, request)
                response = decode_check_response(receive_ipc_frame(left))
                thread.join(1.0)

            self.assertFalse(thread.is_alive())
            self.assertEqual(errors, [])
            self.assertEqual(response["status"], "verified")
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0][0], ("/fixed/snapshots", "/fixed/watchdog"))
            self.assertEqual(calls[0][1]["transaction_id"], TX)
            self.assertEqual(calls[0][1]["expected_uid"], os.geteuid())
        finally:
            left.close()
            right.close()
            thread.join(1.0)


    def test_check_only_connection_rejects_wrong_peer_before_worker(self):
        import os
        import socket
        import threading
        from lib.firewall_rollback_ipc import handle_check_only_connection
        left, right = socket.socketpair()
        errors = []
        calls = []
        wrong_uid = 2147483646 if os.geteuid() == 2147483647 else 2147483647
        def worker(*args, **kwargs):
            calls.append(True)
            raise AssertionError("worker must not run for an unauthorized peer")
        def serve():
            try:
                handle_check_only_connection(
                    right, snapshot_directory="/fixed/snapshots",
                    watchdog_directory="/fixed/watchdog",
                    expected_uid=wrong_uid, expected_gid=os.getegid(),
                    timeout=1.0, worker=worker,
                )
            except Exception as exc:
                errors.append(exc)
            finally:
                right.close()
        thread = threading.Thread(target=serve)
        try:
            thread.start()
            left.settimeout(1.0)
            self.assertEqual(left.recv(1), b"")
            thread.join(2.0)
            self.assertFalse(thread.is_alive())
            self.assertEqual(len(errors), 1)
            self.assertIsInstance(errors[0], FirewallRollbackIPCError)
            self.assertEqual(calls, [])
        finally:
            left.close()
            right.close()
            if thread.is_alive():
                thread.join(1.0)

    def test_check_only_connection_rejects_mutation_claims_and_bad_timeout(self):
        import os
        import socket
        import threading
        from lib.firewall_rollback_ipc import handle_check_only_connection, send_ipc_frame
        for timeout in (0, -1, True, 31, float("inf")):
            left, right = socket.socketpair()
            try:
                with self.subTest(timeout=timeout):
                    with self.assertRaises(FirewallRollbackIPCError):
                        handle_check_only_connection(
                            right, snapshot_directory="/fixed/snapshots",
                            watchdog_directory="/fixed/watchdog",
                            expected_uid=os.geteuid(), expected_gid=os.getegid(),
                            timeout=timeout, worker=lambda *a, **k: {},
                        )
            finally:
                left.close()
                right.close()

        left, right = socket.socketpair()
        errors = []
        def bad_worker(snapshot_dir, watchdog_dir, *, transaction_id, expected_uid):
            return {
                "transaction_id": transaction_id,
                "worker_mode": "check_only",
                "progress_phase": "CHECK_ONLY_VERIFIED",
                "preflight_verified": True,
                "journal_changed": False,
                "nftables_mutated": True,
                "rollback_allowed": False,
                "application_allowed": False,
                "worker_ready": False,
            }
        def serve():
            try:
                handle_check_only_connection(
                    right, snapshot_directory="/fixed/snapshots",
                    watchdog_directory="/fixed/watchdog",
                    expected_uid=os.geteuid(), expected_gid=os.getegid(),
                    timeout=1.0, worker=bad_worker,
                )
            except Exception as exc:
                errors.append(exc)
            finally:
                right.close()
        thread = threading.Thread(target=serve)
        try:
            thread.start()
            request = (
                '{"schema":1,"operation":"check_only","transaction_id":"' + TX + '"}'
            ).encode()
            send_ipc_frame(left, request)
            left.settimeout(1.0)
            self.assertEqual(left.recv(1), b"")
            thread.join(2.0)
            self.assertFalse(thread.is_alive())
            self.assertEqual(len(errors), 1)
            self.assertIsInstance(errors[0], FirewallRollbackIPCError)
        finally:
            left.close()
            right.close()
            if thread.is_alive():
                thread.join(1.0)

    def test_systemd_listener_validation_accepts_only_expected_stream_listener(self):
        import os
        import socket
        import tempfile
        from lib.firewall_rollback_ipc import validate_systemd_unix_listener

        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "rollback.sock")
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                listener.bind(path)
                listener.listen(1)
                self.assertIsNone(
                    validate_systemd_unix_listener(listener, expected_path=path)
                )
            finally:
                listener.close()

    def test_systemd_listener_validation_rejects_wrong_path_and_socket_type(self):
        import os
        import socket
        import tempfile
        from lib.firewall_rollback_ipc import validate_systemd_unix_listener

        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "rollback.sock")
            other = os.path.join(directory, "other.sock")
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                listener.bind(path)
                listener.listen(1)
                with self.assertRaises(FirewallRollbackIPCError):
                    validate_systemd_unix_listener(listener, expected_path=other)
                with self.assertRaises(FirewallRollbackIPCError):
                    validate_systemd_unix_listener(listener, expected_path="relative.sock")
            finally:
                listener.close()

            datagram = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            try:
                with self.assertRaises(FirewallRollbackIPCError):
                    validate_systemd_unix_listener(datagram, expected_path=path)
            finally:
                datagram.close()




    def test_systemd_activation_environment_accepts_exact_single_descriptor(self):
        import os
        from lib.firewall_rollback_ipc import validate_systemd_activation_environment
        self.assertEqual(
            validate_systemd_activation_environment(
                {"LISTEN_PID": str(os.getpid()), "LISTEN_FDS": "1",
                 "LISTEN_FDNAMES": "rollback"},
                expected_pid=os.getpid(), expected_fd_name="rollback",
            ),
            3,
        )

    def test_systemd_activation_environment_rejects_bad_metadata(self):
        import os
        from lib.firewall_rollback_ipc import (
            FirewallRollbackIPCError, validate_systemd_activation_environment,
        )
        pid = os.getpid()
        invalid = (
            ({}, pid, None),
            ({"LISTEN_PID": str(pid + 1), "LISTEN_FDS": "1"}, pid, None),
            ({"LISTEN_PID": str(pid), "LISTEN_FDS": "0"}, pid, None),
            ({"LISTEN_PID": str(pid), "LISTEN_FDS": "2"}, pid, None),
            ({"LISTEN_PID": str(pid), "LISTEN_FDS": "1:2"}, pid, None),
            ({"LISTEN_PID": "0" + str(pid), "LISTEN_FDS": "1"}, pid, None),
            ({"LISTEN_PID": "9" * 5000, "LISTEN_FDS": "1"}, pid, None),
            ({"LISTEN_PID": str(pid), "LISTEN_FDS": "9" * 5000}, pid, None),
            ({"LISTEN_PID": str(pid), "LISTEN_FDS": "1",
              "LISTEN_FDNAMES": "other"}, pid, "rollback"),
        )
        for environ, expected_pid, expected_name in invalid:
            with self.subTest(environ=environ):
                with self.assertRaises(FirewallRollbackIPCError):
                    validate_systemd_activation_environment(
                        environ, expected_pid=expected_pid,
                        expected_fd_name=expected_name,
                    )


    def test_acquire_systemd_listener_duplicates_and_validates_descriptor(self):
        import os
        import socket
        import tempfile
        from unittest.mock import patch
        from lib.firewall_rollback_ipc import acquire_systemd_unix_listener

        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "rollback.sock")
            original = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            original.bind(path)
            original.listen(1)
            duplicate = original.dup()
            try:
                env = {
                    "LISTEN_PID": str(os.getpid()),
                    "LISTEN_FDS": "1",
                    "LISTEN_FDNAMES": "rollback",
                }
                with patch("socket.fromfd", return_value=duplicate) as fromfd:
                    acquired = acquire_systemd_unix_listener(
                        expected_path=path, environ=env,
                        expected_pid=os.getpid(), expected_fd_name="rollback",
                    )
                self.assertIs(acquired, duplicate)
                fromfd.assert_called_once_with(3, socket.AF_UNIX, socket.SOCK_STREAM)
                acquired.close()
            finally:
                original.close()
                if duplicate.fileno() >= 0:
                    duplicate.close()

    def test_acquire_systemd_listener_closes_invalid_duplicate(self):
        import os
        import socket
        from unittest.mock import patch
        from lib.firewall_rollback_ipc import (
            FirewallRollbackIPCError, acquire_systemd_unix_listener,
        )
        invalid = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        env = {
            "LISTEN_PID": str(os.getpid()),
            "LISTEN_FDS": "1",
            "LISTEN_FDNAMES": "rollback",
        }
        try:
            with patch("socket.fromfd", return_value=invalid):
                with self.assertRaises(FirewallRollbackIPCError):
                    acquire_systemd_unix_listener(
                        expected_path="/run/router-control/rollback.sock",
                        environ=env, expected_pid=os.getpid(),
                        expected_fd_name="rollback",
                    )
            self.assertEqual(invalid.fileno(), -1)
        finally:
            if invalid.fileno() >= 0:
                invalid.close()



    def test_systemd_socket_path_validation_accepts_exact_owner_and_modes(self):
        import os
        import socket
        import tempfile
        from lib.firewall_rollback_ipc import validate_systemd_socket_path

        with tempfile.TemporaryDirectory() as root:
            directory = os.path.join(root, "router-control")
            os.mkdir(directory, 0o700)
            path = os.path.join(directory, "rollback.sock")
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                listener.bind(path)
                os.chmod(directory, 0o700)
                os.chmod(path, 0o600)
                self.assertIsNone(validate_systemd_socket_path(
                    path, expected_uid=os.geteuid(), expected_gid=os.getegid()
                ))
            finally:
                listener.close()

    def test_systemd_socket_path_validation_rejects_unsafe_directory_and_socket(self):
        import os
        import socket
        import tempfile
        from lib.firewall_rollback_ipc import validate_systemd_socket_path

        with tempfile.TemporaryDirectory() as root:
            directory = os.path.join(root, "router-control")
            os.mkdir(directory, 0o700)
            path = os.path.join(directory, "rollback.sock")
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                listener.bind(path)
                os.chmod(path, 0o600)
                os.chmod(directory, 0o755)
                with self.assertRaises(FirewallRollbackIPCError):
                    validate_systemd_socket_path(
                        path, expected_uid=os.geteuid(), expected_gid=os.getegid()
                    )
                os.chmod(directory, 0o700)
                os.chmod(path, 0o666)
                with self.assertRaises(FirewallRollbackIPCError):
                    validate_systemd_socket_path(
                        path, expected_uid=os.geteuid(), expected_gid=os.getegid()
                    )
                os.unlink(path)
                os.symlink(directory, path)
                with self.assertRaises(FirewallRollbackIPCError):
                    validate_systemd_socket_path(
                        path, expected_uid=os.geteuid(), expected_gid=os.getegid()
                    )
            finally:
                listener.close()


    def test_check_only_listener_serves_one_client_and_stops_cleanly(self):
        import os
        import socket
        import tempfile
        import threading
        from lib.firewall_rollback_ipc import (
            serve_check_only_listener, send_ipc_frame,
            receive_ipc_frame, decode_check_response,
        )

        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "rollback.sock")
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            listener.bind(path)
            listener.listen(4)
            stop_event = threading.Event()
            handled = []
            errors = []

            def worker(snapshot_dir, watchdog_dir, *, transaction_id, expected_uid):
                return {
                    "transaction_id": transaction_id,
                    "worker_mode": "check_only",
                    "progress_phase": "CHECK_ONLY_VERIFIED",
                    "preflight_verified": True,
                    "journal_changed": False,
                    "nftables_mutated": False,
                    "rollback_allowed": False,
                    "application_allowed": False,
                    "worker_ready": False,
                }

            def serve():
                try:
                    handled.append(serve_check_only_listener(
                        listener,
                        snapshot_directory="/fixed/snapshots",
                        watchdog_directory="/fixed/watchdog",
                        stop_event=stop_event,
                        expected_uid=os.geteuid(),
                        expected_gid=os.getegid(),
                        accept_timeout=0.05,
                        connection_timeout=1.0,
                        worker=worker,
                    ))
                except Exception as exc:
                    errors.append(exc)

            thread = threading.Thread(target=serve)
            thread.start()
            client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                client.settimeout(2.0)
                client.connect(path)
                request = (
                    '{"schema":1,"operation":"check_only","transaction_id":"'
                    + TX + '"}'
                ).encode()
                send_ipc_frame(client, request)
                response = decode_check_response(receive_ipc_frame(client))
                self.assertEqual(response["status"], "verified")
                self.assertEqual(response["transaction_id"], TX)
                stop_event.set()
                thread.join(2.0)
                self.assertFalse(thread.is_alive(), "IPC accept loop did not stop")
                self.assertEqual(errors, [])
                self.assertEqual(handled, [1])
            finally:
                stop_event.set()
                client.close()
                listener.close()
                thread.join(1.0)


    def test_check_only_listener_isolates_malformed_client_and_serves_next(self):
        import os
        import socket
        import tempfile
        import threading
        from lib.firewall_rollback_ipc import (
            serve_check_only_listener, send_ipc_frame,
            receive_ipc_frame, decode_check_response,
        )

        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "rollback.sock")
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            listener.bind(path)
            listener.listen(4)
            stop_event = threading.Event()
            handled = []
            errors = []
            worker_calls = []

            def worker(snapshot_dir, watchdog_dir, *, transaction_id, expected_uid):
                worker_calls.append(transaction_id)
                return {
                    "transaction_id": transaction_id,
                    "worker_mode": "check_only",
                    "progress_phase": "CHECK_ONLY_VERIFIED",
                    "preflight_verified": True,
                    "journal_changed": False,
                    "nftables_mutated": False,
                    "rollback_allowed": False,
                    "application_allowed": False,
                    "worker_ready": False,
                }

            def serve():
                try:
                    handled.append(serve_check_only_listener(
                        listener,
                        snapshot_directory="/fixed/snapshots",
                        watchdog_directory="/fixed/watchdog",
                        stop_event=stop_event,
                        expected_uid=os.geteuid(),
                        expected_gid=os.getegid(),
                        accept_timeout=0.05,
                        connection_timeout=0.5,
                        worker=worker,
                    ))
                except Exception as exc:
                    errors.append(exc)

            thread = threading.Thread(target=serve)
            thread.start()
            malformed = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            valid = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                malformed.settimeout(2.0)
                malformed.connect(path)
                send_ipc_frame(malformed, b'{"schema":1,"operation":"apply"}')
                malformed.shutdown(socket.SHUT_WR)
                self.assertEqual(malformed.recv(1), b"")

                valid.settimeout(2.0)
                valid.connect(path)
                request = (
                    '{"schema":1,"operation":"check_only","transaction_id":"'
                    + TX + '"}'
                ).encode()
                send_ipc_frame(valid, request)
                response = decode_check_response(receive_ipc_frame(valid))
                self.assertEqual(response["status"], "verified")
                self.assertEqual(response["transaction_id"], TX)

                stop_event.set()
                thread.join(2.0)
                self.assertFalse(thread.is_alive(), "IPC accept loop did not stop")
                self.assertEqual(errors, [])
                self.assertEqual(handled, [2])
                self.assertEqual(worker_calls, [TX])
            finally:
                stop_event.set()
                malformed.close()
                valid.close()
                listener.close()
                thread.join(1.0)


    def test_check_only_listener_times_out_slow_client_and_serves_next(self):
        import os
        import socket
        import tempfile
        import threading
        import time
        from lib.firewall_rollback_ipc import (
            serve_check_only_listener, send_ipc_frame,
            receive_ipc_frame, decode_check_response,
        )

        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "rollback.sock")
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            listener.bind(path)
            listener.listen(4)
            stop_event = threading.Event()
            handled = []
            errors = []
            worker_calls = []

            def worker(snapshot_dir, watchdog_dir, *, transaction_id, expected_uid):
                worker_calls.append(transaction_id)
                return {
                    "transaction_id": transaction_id,
                    "worker_mode": "check_only",
                    "progress_phase": "CHECK_ONLY_VERIFIED",
                    "preflight_verified": True,
                    "journal_changed": False,
                    "nftables_mutated": False,
                    "rollback_allowed": False,
                    "application_allowed": False,
                    "worker_ready": False,
                }

            def serve():
                try:
                    handled.append(serve_check_only_listener(
                        listener,
                        snapshot_directory="/fixed/snapshots",
                        watchdog_directory="/fixed/watchdog",
                        stop_event=stop_event,
                        expected_uid=os.geteuid(),
                        expected_gid=os.getegid(),
                        accept_timeout=0.05,
                        connection_timeout=0.2,
                        worker=worker,
                    ))
                except Exception as exc:
                    errors.append(exc)

            thread = threading.Thread(target=serve)
            thread.start()
            slow = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            valid = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                slow.settimeout(2.0)
                slow.connect(path)
                # Announce a bounded frame but deliberately withhold its body.
                slow.sendall((8).to_bytes(4, "big") + b"{")

                # Queue a legitimate client while the first connection is
                # blocked on its incomplete frame. The server must process it
                # after the first connection's finite timeout expires.
                valid.settimeout(2.0)
                valid.connect(path)
                request = (
                    '{"schema":1,"operation":"check_only","transaction_id":"'
                    + TX + '"}'
                ).encode()
                send_ipc_frame(valid, request)

                response = decode_check_response(receive_ipc_frame(valid))
                self.assertEqual(response["status"], "verified")
                self.assertEqual(response["transaction_id"], TX)
                self.assertEqual(slow.recv(1), b"")

                stop_event.set()
                thread.join(2.0)
                self.assertFalse(thread.is_alive(), "IPC accept loop did not stop")
                self.assertEqual(errors, [])
                self.assertEqual(handled, [2])
                self.assertEqual(worker_calls, [TX])
            finally:
                stop_event.set()
                slow.close()
                valid.close()
                listener.close()
                thread.join(1.0)


    def test_check_only_listener_handles_clients_sequentially(self):
        import os
        import socket
        import tempfile
        import threading
        from lib.firewall_rollback_ipc import (
            serve_check_only_listener, send_ipc_frame,
            receive_ipc_frame, decode_check_response,
        )

        tx_first = TX
        tx_second = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
        first_worker_started = threading.Event()
        release_first_worker = threading.Event()
        second_worker_started = threading.Event()
        worker_calls = []
        handled = []
        errors = []
        stop_event = threading.Event()

        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "rollback.sock")
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            listener.bind(path)
            listener.listen(4)

            def worker(snapshot_dir, watchdog_dir, *, transaction_id, expected_uid):
                worker_calls.append(transaction_id)
                if transaction_id == tx_first:
                    first_worker_started.set()
                    if not release_first_worker.wait(2.0):
                        raise RuntimeError("test did not release first worker")
                elif transaction_id == tx_second:
                    second_worker_started.set()
                return {
                    "transaction_id": transaction_id,
                    "worker_mode": "check_only",
                    "progress_phase": "CHECK_ONLY_VERIFIED",
                    "preflight_verified": True,
                    "journal_changed": False,
                    "nftables_mutated": False,
                    "rollback_allowed": False,
                    "application_allowed": False,
                    "worker_ready": False,
                }

            def serve():
                try:
                    handled.append(serve_check_only_listener(
                        listener,
                        snapshot_directory="/fixed/snapshots",
                        watchdog_directory="/fixed/watchdog",
                        stop_event=stop_event,
                        expected_uid=os.geteuid(),
                        expected_gid=os.getegid(),
                        accept_timeout=0.05,
                        connection_timeout=1.0,
                        worker=worker,
                    ))
                except Exception as exc:
                    errors.append(exc)

            thread = threading.Thread(target=serve)
            first = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            second = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            thread.start()
            try:
                first.settimeout(2.0)
                first.connect(path)
                first_request = (
                    '{"schema":1,"operation":"check_only","transaction_id":"'
                    + tx_first + '"}'
                ).encode()
                send_ipc_frame(first, first_request)
                self.assertTrue(first_worker_started.wait(1.0))

                second.settimeout(2.0)
                second.connect(path)
                second_request = (
                    '{"schema":1,"operation":"check_only","transaction_id":"'
                    + tx_second + '"}'
                ).encode()
                send_ipc_frame(second, second_request)

                # The first worker is deliberately held open. The sequential
                # listener must not invoke the second worker concurrently.
                self.assertFalse(second_worker_started.wait(0.1))
                self.assertEqual(worker_calls, [tx_first])

                release_first_worker.set()
                first_response = decode_check_response(receive_ipc_frame(first))
                second_response = decode_check_response(receive_ipc_frame(second))
                self.assertEqual(first_response["transaction_id"], tx_first)
                self.assertEqual(second_response["transaction_id"], tx_second)
                self.assertEqual(first_response["status"], "verified")
                self.assertEqual(second_response["status"], "verified")
                self.assertTrue(second_worker_started.is_set())

                stop_event.set()
                thread.join(2.0)
                self.assertFalse(thread.is_alive(), "IPC accept loop did not stop")
                self.assertEqual(errors, [])
                self.assertEqual(handled, [2])
                self.assertEqual(worker_calls, [tx_first, tx_second])
            finally:
                release_first_worker.set()
                stop_event.set()
                first.close()
                second.close()
                listener.close()
                thread.join(1.0)


    def test_systemd_socket_path_validation_rejects_symlinked_ancestor(self):
        import os
        import socket
        import tempfile
        from lib.firewall_rollback_ipc import validate_systemd_socket_path

        with tempfile.TemporaryDirectory() as root:
            real_root = os.path.join(root, "real")
            directory = os.path.join(real_root, "router-control")
            alias = os.path.join(root, "alias")
            os.mkdir(real_root, 0o700)
            os.mkdir(directory, 0o700)
            os.symlink(real_root, alias)
            path = os.path.join(alias, "router-control", "rollback.sock")
            actual_path = os.path.join(directory, "rollback.sock")
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                listener.bind(actual_path)
                os.chmod(directory, 0o700)
                os.chmod(actual_path, 0o600)
                with self.assertRaises(FirewallRollbackIPCError):
                    validate_systemd_socket_path(
                        path, expected_uid=os.geteuid(), expected_gid=os.getegid()
                    )
            finally:
                listener.close()




    def test_check_only_listener_isolates_client_disconnect_during_response(self):
        import os
        import socket
        import tempfile
        import threading
        from lib.firewall_rollback_ipc import (
            serve_check_only_listener, send_ipc_frame,
            receive_ipc_frame, decode_check_response,
        )

        tx_disconnected = TX
        tx_valid = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
        worker_started = threading.Event()
        release_worker = threading.Event()
        worker_calls = []
        handled = []
        errors = []
        stop_event = threading.Event()

        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "rollback.sock")
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            listener.bind(path)
            listener.listen(4)

            def worker(snapshot_dir, watchdog_dir, *, transaction_id, expected_uid):
                worker_calls.append(transaction_id)
                if transaction_id == tx_disconnected:
                    worker_started.set()
                    if not release_worker.wait(2.0):
                        raise RuntimeError("test did not release disconnected worker")
                return {
                    "transaction_id": transaction_id,
                    "worker_mode": "check_only",
                    "progress_phase": "CHECK_ONLY_VERIFIED",
                    "preflight_verified": True,
                    "journal_changed": False,
                    "nftables_mutated": False,
                    "rollback_allowed": False,
                    "application_allowed": False,
                    "worker_ready": False,
                }

            def serve():
                try:
                    handled.append(serve_check_only_listener(
                        listener,
                        snapshot_directory="/fixed/snapshots",
                        watchdog_directory="/fixed/watchdog",
                        stop_event=stop_event,
                        expected_uid=os.geteuid(),
                        expected_gid=os.getegid(),
                        accept_timeout=0.05,
                        connection_timeout=1.0,
                        worker=worker,
                    ))
                except Exception as exc:
                    errors.append(exc)

            thread = threading.Thread(target=serve)
            disconnected = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            valid = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            thread.start()
            try:
                disconnected.settimeout(2.0)
                disconnected.connect(path)
                request = (
                    '{"schema":1,"operation":"check_only","transaction_id":"'
                    + tx_disconnected + '"}'
                ).encode()
                send_ipc_frame(disconnected, request)
                self.assertTrue(worker_started.wait(1.0))

                # Refuse the response while keeping the request direction
                # available. The worker is held until the read side is shut.
                disconnected.shutdown(socket.SHUT_RD)
                release_worker.set()

                valid.settimeout(2.0)
                valid.connect(path)
                valid_request = (
                    '{"schema":1,"operation":"check_only","transaction_id":"'
                    + tx_valid + '"}'
                ).encode()
                send_ipc_frame(valid, valid_request)
                response = decode_check_response(receive_ipc_frame(valid))
                self.assertEqual(response["status"], "verified")
                self.assertEqual(response["transaction_id"], tx_valid)

                stop_event.set()
                thread.join(2.0)
                self.assertFalse(thread.is_alive(), "IPC accept loop did not stop")
                self.assertEqual(errors, [])
                self.assertEqual(handled, [2])
                self.assertEqual(worker_calls, [tx_disconnected, tx_valid])
            finally:
                release_worker.set()
                stop_event.set()
                disconnected.close()
                valid.close()
                listener.close()
                thread.join(1.0)




    def test_check_only_listener_isolates_eof_mid_frame_and_serves_next(self):
        import os
        import socket
        import tempfile
        import threading
        from lib.firewall_rollback_ipc import (
            serve_check_only_listener, send_ipc_frame,
            receive_ipc_frame, decode_check_response,
        )

        worker_calls = []
        handled = []
        errors = []
        stop_event = threading.Event()

        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "rollback.sock")
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            listener.bind(path)
            listener.listen(4)

            def worker(snapshot_dir, watchdog_dir, *, transaction_id, expected_uid):
                worker_calls.append(transaction_id)
                return {
                    "transaction_id": transaction_id,
                    "worker_mode": "check_only",
                    "progress_phase": "CHECK_ONLY_VERIFIED",
                    "preflight_verified": True,
                    "journal_changed": False,
                    "nftables_mutated": False,
                    "rollback_allowed": False,
                    "application_allowed": False,
                    "worker_ready": False,
                }

            def serve():
                try:
                    handled.append(serve_check_only_listener(
                        listener,
                        snapshot_directory="/fixed/snapshots",
                        watchdog_directory="/fixed/watchdog",
                        stop_event=stop_event,
                        expected_uid=os.geteuid(),
                        expected_gid=os.getegid(),
                        accept_timeout=0.05,
                        connection_timeout=1.0,
                        worker=worker,
                    ))
                except Exception as exc:
                    errors.append(exc)

            thread = threading.Thread(target=serve)
            incomplete = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            valid = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            thread.start()
            try:
                incomplete.settimeout(2.0)
                incomplete.connect(path)
                # Declare an eight-byte payload, send only one byte, then
                # close the write direction to force an EOF mid-frame.
                incomplete.sendall((8).to_bytes(4, "big") + b"{")
                incomplete.shutdown(socket.SHUT_WR)
                self.assertEqual(incomplete.recv(1), b"")

                valid.settimeout(2.0)
                valid.connect(path)
                request = (
                    '{"schema":1,"operation":"check_only","transaction_id":"'
                    + TX + '"}'
                ).encode()
                send_ipc_frame(valid, request)
                response = decode_check_response(receive_ipc_frame(valid))
                self.assertEqual(response["status"], "verified")
                self.assertEqual(response["transaction_id"], TX)

                stop_event.set()
                thread.join(2.0)
                self.assertFalse(thread.is_alive(), "IPC accept loop did not stop")
                self.assertEqual(errors, [])
                self.assertEqual(handled, [2])
                self.assertEqual(worker_calls, [TX])
            finally:
                stop_event.set()
                incomplete.close()
                valid.close()
                listener.close()
                thread.join(1.0)




    def test_acquire_systemd_listener_uses_real_fd3_and_preserves_ownership(self):
        import os
        import socket
        import tempfile
        from lib.firewall_rollback_ipc import acquire_systemd_unix_listener

        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "rollback.sock")
            original = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            original.bind(path)
            original.listen(1)

            saved_fd = None
            try:
                try:
                    saved_fd = os.dup(3)
                except OSError:
                    saved_fd = None

                os.dup2(original.fileno(), 3)
                environ = {
                    "LISTEN_PID": str(os.getpid()),
                    "LISTEN_FDS": "1",
                    "LISTEN_FDNAMES": "rollback",
                }
                acquired = acquire_systemd_unix_listener(
                    expected_path=path,
                    environ=environ,
                    expected_pid=os.getpid(),
                    expected_fd_name="rollback",
                )
                try:
                    self.assertIsInstance(acquired, socket.socket)
                    self.assertNotEqual(acquired.fileno(), 3)
                    self.assertFalse(os.get_inheritable(acquired.fileno()))
                    self.assertEqual(acquired.getsockname(), path)
                    self.assertEqual(
                        original.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN),
                        1,
                    )
                finally:
                    acquired.close()

                # Closing the acquired duplicate must not consume systemd's
                # original descriptor; the listener remains valid.
                self.assertGreaterEqual(original.fileno(), 0)
                self.assertEqual(
                    original.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN),
                    1,
                )
            finally:
                if saved_fd is None:
                    try:
                        os.close(3)
                    except OSError:
                        pass
                else:
                    os.dup2(saved_fd, 3)
                    os.close(saved_fd)
                original.close()




    def test_acquire_systemd_listener_rejects_wrong_real_fd3_path_without_closing_original(self):
        import os
        import socket
        import tempfile
        from lib.firewall_rollback_ipc import (
            FirewallRollbackIPCError, acquire_systemd_unix_listener,
        )

        with tempfile.TemporaryDirectory() as directory:
            actual_path = os.path.join(directory, "actual.sock")
            expected_path = os.path.join(directory, "expected.sock")
            original = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            original.bind(actual_path)
            original.listen(1)
            saved_fd = None
            try:
                try:
                    saved_fd = os.dup(3)
                except OSError:
                    saved_fd = None
                os.dup2(original.fileno(), 3)
                environ = {
                    "LISTEN_PID": str(os.getpid()),
                    "LISTEN_FDS": "1",
                    "LISTEN_FDNAMES": "rollback",
                }
                with self.assertRaises(FirewallRollbackIPCError):
                    acquire_systemd_unix_listener(
                        expected_path=expected_path,
                        environ=environ,
                        expected_pid=os.getpid(),
                        expected_fd_name="rollback",
                    )
                # Validation failure must close only the process-owned
                # duplicate, never systemd's original listening descriptor.
                self.assertGreaterEqual(original.fileno(), 0)
                self.assertEqual(
                    original.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN),
                    1,
                )
                self.assertEqual(original.getsockname(), actual_path)
            finally:
                if saved_fd is None:
                    try:
                        os.close(3)
                    except OSError:
                        pass
                else:
                    os.dup2(saved_fd, 3)
                    os.close(saved_fd)
                original.close()


    def test_check_only_listener_stops_after_idle_client_times_out(self):
        import os
        import socket
        import tempfile
        import threading
        from unittest.mock import patch
        import lib.firewall_rollback_ipc as ipc

        accepted = threading.Event()
        stop_event = threading.Event()
        handled = []
        errors = []

        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "rollback.sock")
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            listener.bind(path)
            listener.listen(2)

            original_handler = ipc.handle_check_only_connection

            def observe_handler(*args, **kwargs):
                accepted.set()
                return original_handler(*args, **kwargs)

            def serve():
                try:
                    handled.append(ipc.serve_check_only_listener(
                        listener,
                        snapshot_directory="/fixed/snapshots",
                        watchdog_directory="/fixed/watchdog",
                        stop_event=stop_event,
                        expected_uid=os.geteuid(),
                        expected_gid=os.getegid(),
                        accept_timeout=0.02,
                        connection_timeout=0.15,
                        worker=lambda *args, **kwargs: self.fail(
                            "incomplete frame must not reach the worker"
                        ),
                    ))
                except Exception as exc:
                    errors.append(exc)

            client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            thread = threading.Thread(target=serve)
            try:
                with patch(
                    "lib.firewall_rollback_ipc.handle_check_only_connection",
                    side_effect=observe_handler,
                ):
                    thread.start()
                    client.settimeout(1.0)
                    client.connect(path)
                    # An idle accepted connection remains active until its
                    # bounded connection timeout expires.
                    self.assertTrue(accepted.wait(1.0), "server did not accept client")
                    stop_event.set()
                    thread.join(1.0)

                self.assertFalse(thread.is_alive(), "IPC server did not stop after client timeout")
                self.assertEqual(errors, [])
                self.assertEqual(handled, [1])
                self.assertEqual(client.recv(1), b"")
            finally:
                stop_event.set()
                client.close()
                listener.close()
                thread.join(1.0)


    def test_check_only_listener_stops_after_active_client_connection_timeout(self):
        import os
        import socket
        import tempfile
        import threading
        from unittest.mock import patch
        import lib.firewall_rollback_ipc as ipc

        accepted = threading.Event()
        stop_event = threading.Event()
        handled = []
        errors = []

        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "rollback.sock")
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            listener.bind(path)
            listener.listen(2)

            original_handler = ipc.handle_check_only_connection

            def observe_handler(*args, **kwargs):
                accepted.set()
                return original_handler(*args, **kwargs)

            def serve():
                try:
                    handled.append(ipc.serve_check_only_listener(
                        listener,
                        snapshot_directory="/fixed/snapshots",
                        watchdog_directory="/fixed/watchdog",
                        stop_event=stop_event,
                        expected_uid=os.geteuid(),
                        expected_gid=os.getegid(),
                        accept_timeout=0.02,
                        connection_timeout=0.15,
                        worker=lambda *args, **kwargs: self.fail(
                            "incomplete frame must not reach the worker"
                        ),
                    ))
                except Exception as exc:
                    errors.append(exc)

            client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            thread = threading.Thread(target=serve)
            try:
                with patch(
                    "lib.firewall_rollback_ipc.handle_check_only_connection",
                    side_effect=observe_handler,
                ):
                    thread.start()
                    client.settimeout(1.0)
                    client.connect(path)
                    # Keep an accepted request active with an incomplete frame.
                    client.sendall((8).to_bytes(4, "big") + b"{")
                    self.assertTrue(accepted.wait(1.0), "server did not accept client")
                    stop_event.set()
                    thread.join(1.0)

                self.assertFalse(
                    thread.is_alive(),
                    "IPC server did not stop within the bounded client timeout",
                )
                self.assertEqual(errors, [])
                self.assertEqual(handled, [1])
            finally:
                stop_event.set()
                client.close()
                listener.close()
                thread.join(1.0)


    def test_check_only_listener_can_restart_after_owner_closes_and_unlinks_socket(self):
        import os
        import socket
        import tempfile
        import threading
        from lib.firewall_rollback_ipc import serve_check_only_listener

        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "rollback.sock")

            for cycle in (1, 2):
                listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                listener.bind(path)
                listener.listen(2)
                stop_event = threading.Event()
                handled = []
                errors = []

                def serve():
                    try:
                        handled.append(serve_check_only_listener(
                            listener,
                            snapshot_directory="/fixed/snapshots",
                            watchdog_directory="/fixed/watchdog",
                            stop_event=stop_event,
                            expected_uid=os.geteuid(),
                            expected_gid=os.getegid(),
                            accept_timeout=0.02,
                            connection_timeout=0.15,
                            worker=lambda *args, **kwargs: self.fail(
                                "idle restart probe must not reach worker"
                            ),
                        ))
                    except Exception as exc:
                        errors.append(exc)

                thread = threading.Thread(target=serve)
                client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                try:
                    thread.start()
                    client.settimeout(1.0)
                    client.connect(path)
                    stop_event.set()
                    thread.join(1.0)
                    self.assertFalse(thread.is_alive(), "IPC listener did not stop")
                    self.assertEqual(errors, [])
                    self.assertEqual(handled, [1])
                finally:
                    stop_event.set()
                    client.close()
                    listener.close()
                    thread.join(1.0)

                # The listener loop does not own the filesystem entry. Its
                # service owner must close and unlink it before a restart.
                os.unlink(path)
                self.assertFalse(os.path.lexists(path))

            # A second bind at the identical path proves the previous
            # lifecycle left no live socket entry behind.
            probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                probe.bind(path)
                probe.listen(1)
                self.assertTrue(os.path.exists(path))
            finally:
                probe.close()
                os.unlink(path)


    def test_check_only_listener_stops_immediately_when_stop_is_already_set(self):
        import os
        import socket
        import tempfile
        import threading
        from lib.firewall_rollback_ipc import serve_check_only_listener

        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "rollback.sock")
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            listener.bind(path)
            listener.listen(1)
            stop_event = threading.Event()
            stop_event.set()
            try:
                handled = serve_check_only_listener(
                    listener,
                    snapshot_directory="/fixed/snapshots",
                    watchdog_directory="/fixed/watchdog",
                    stop_event=stop_event,
                    expected_uid=os.geteuid(),
                    expected_gid=os.getegid(),
                    accept_timeout=0.02,
                    connection_timeout=0.15,
                    worker=lambda *args, **kwargs: self.fail(
                        "pre-stopped listener must not invoke worker"
                    ),
                )
                self.assertEqual(handled, 0)
                # The serving loop does not own or close the activated FD.
                self.assertEqual(
                    listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN), 1
                )
                self.assertTrue(os.path.exists(path))
            finally:
                listener.close()
                os.unlink(path)


if __name__ == "__main__":
    unittest.main()
