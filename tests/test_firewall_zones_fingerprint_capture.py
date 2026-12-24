import json
import subprocess
import unittest
from unittest import mock

from lib.firewall_zones_fingerprint import (
    FirewallFingerprintError,
    capture_owned_table_fingerprint,
)
from lib.firewall_zones_ownership import OWNER_MARKER


def ruleset():
    return {"nftables": [
        {"table": {"family": "inet", "name": "router_control_zones"}},
        {"chain": {"family": "inet", "table": "router_control_zones",
                   "name": "zone_forward"}},
        {"rule": {"family": "inet", "table": "router_control_zones",
                  "chain": "zone_forward", "comment": OWNER_MARKER,
                  "expr": [
                      {"match": {"left": {"ct": {"key": "state"}}, "op": "in",
                                 "right": {"set": ["established", "related"]}}},
                      {"accept": None},
                  ]}},
        {"table": {"family": "inet", "name": "filter"}},
    ]}


def runner_for(payload, *, returncode=0, stderr=""):
    calls = []

    def run(args, **kwargs):
        calls.append((args, kwargs))
        output = payload if isinstance(payload, str) else json.dumps(payload)
        return subprocess.CompletedProcess(args, returncode, output, stderr)

    run.calls = calls
    return run


class LiveFirewallFingerprintCaptureTests(unittest.TestCase):
    def test_capture_uses_one_fixed_read_only_command(self):
        runner = runner_for(ruleset())
        result = capture_owned_table_fingerprint(runner=runner)
        self.assertEqual(len(result["sha256"]), 64)
        self.assertFalse(result["application_allowed"])
        self.assertFalse(result["nftables_mutated"])
        self.assertEqual(runner.calls, [(
            ["nft", "-j", "list", "ruleset"],
            {"capture_output": True, "text": True, "check": False, "timeout": 10},
        )])

    def test_nonzero_exit_is_rejected(self):
        runner = runner_for(ruleset(), returncode=1, stderr="permission denied")
        with self.assertRaises(FirewallFingerprintError):
            capture_owned_table_fingerprint(runner=runner)

    def test_timeout_is_rejected(self):
        def runner(args, **kwargs):
            raise subprocess.TimeoutExpired(args, kwargs["timeout"])
        with self.assertRaises(FirewallFingerprintError):
            capture_owned_table_fingerprint(runner=runner)

    def test_missing_command_is_rejected(self):
        def runner(args, **kwargs):
            raise FileNotFoundError("nft")
        with self.assertRaises(FirewallFingerprintError):
            capture_owned_table_fingerprint(runner=runner)

    def test_invalid_json_and_duplicate_keys_are_rejected(self):
        for output in ("{", '{"nftables":[],"nftables":[]}', '{"nftables":[{"metainfo":{"x":NaN}}]}'):
            with self.subTest(output=output):
                with self.assertRaises(FirewallFingerprintError):
                    capture_owned_table_fingerprint(runner=runner_for(output))

    def test_foreign_or_missing_marker_is_rejected(self):
        changed = ruleset()
        changed["nftables"][2]["rule"]["comment"] = "foreign"
        with self.assertRaises(FirewallFingerprintError):
            capture_owned_table_fingerprint(runner=runner_for(changed))

    def test_oversized_and_empty_output_are_rejected(self):
        for output in ("", " " * (4 * 1024 * 1024 + 1)):
            with self.subTest(length=len(output)):
                with self.assertRaises(FirewallFingerprintError):
                    capture_owned_table_fingerprint(runner=runner_for(output))

    def test_invalid_timeout_is_rejected_before_runner(self):
        runner = runner_for(ruleset())
        for timeout in (0, 61, True, 1.5):
            with self.subTest(timeout=timeout):
                with self.assertRaises(FirewallFingerprintError):
                    capture_owned_table_fingerprint(runner=runner, timeout=timeout)
        self.assertEqual(runner.calls, [])


if __name__ == "__main__":
    unittest.main()
