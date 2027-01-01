import subprocess
import unittest
from unittest import mock

from lib.firewall_nft_batch_check import (
    FirewallNftCheckError,
    check_rollback_batch,
)


VALID = (
    "delete table inet router_control_zones\n"
    "add table inet router_control_zones\n"
    "add chain inet router_control_zones zone_forward\n"
)


class FirewallNftBatchCheckTests(unittest.TestCase):
    def test_uses_fixed_check_only_argv_and_stdin(self):
        calls = []

        def runner(argv, **kwargs):
            calls.append((argv, kwargs))
            return subprocess.CompletedProcess(argv, 0, "", "")

        result = check_rollback_batch(VALID, runner=runner)
        self.assertTrue(result["checked"])
        self.assertFalse(result["applied"])
        self.assertFalse(result["mutated"])
        self.assertEqual(calls[0][0], ["nft", "-c", "-f", "-"])
        self.assertEqual(calls[0][1]["input"], VALID)
        self.assertEqual(calls[0][1]["timeout"], 10)

    def test_allows_exact_owned_table_removal_in_check_mode(self):
        batch = "delete table inet router_control_zones\n"
        runner = mock.Mock(return_value=subprocess.CompletedProcess(
            ["nft", "-c", "-f", "-"], 0, "", ""
        ))
        result = check_rollback_batch(batch, runner=runner)
        self.assertTrue(result["checked"])
        self.assertFalse(result["applied"])
        self.assertFalse(result["mutated"])
        runner.assert_called_once_with(
            ["nft", "-c", "-f", "-"],
            input=batch, capture_output=True, text=True,
            check=False, timeout=10,
        )

    def test_removal_form_rejects_any_additional_command(self):
        runner = mock.Mock()
        for batch in (
            "delete table inet router_control_zones\nflush ruleset\n",
            "delete table inet router_control_zones\nadd table inet filter\n",
        ):
            with self.subTest(batch=batch):
                with self.assertRaises(FirewallNftCheckError):
                    check_rollback_batch(batch, runner=runner)
        runner.assert_not_called()

    def test_rejects_empty_or_nul_batch_before_runner(self):
        runner = mock.Mock()
        for value in ("", "add table inet router_control_zones\x00"):
            with self.subTest(value=value):
                with self.assertRaises(FirewallNftCheckError):
                    check_rollback_batch(value, runner=runner)
        runner.assert_not_called()

    def test_rejects_flush_ruleset(self):
        runner = mock.Mock()
        with self.assertRaises(FirewallNftCheckError):
            check_rollback_batch("flush ruleset\n", runner=runner)
        runner.assert_not_called()

    def test_rejects_other_table_addition_or_deletion(self):
        runner = mock.Mock()
        for value in (
            "add table inet filter\n",
            "delete table inet filter\n",
            "add table ip filter\n",
        ):
            with self.subTest(value=value):
                with self.assertRaises(FirewallNftCheckError):
                    check_rollback_batch(value, runner=runner)
        runner.assert_not_called()

    def test_rejects_non_restore_operations_inside_owned_table(self):
        runner = mock.Mock()
        invalid_batches = (
            "add table inet router_control_zones\n",
            "delete table inet router_control_zones\n"
            "add table inet router_control_zones\n"
            "add set inet router_control_zones bad { type ipv4_addr; }\n",
            "delete table inet router_control_zones\n"
            "add table inet router_control_zones\n"
            "add chain inet router_control_zones other\n",
            "delete table inet router_control_zones\n"
            "add table inet router_control_zones\n"
            "add chain inet router_control_zones zone_forward\n"
            "flush table inet router_control_zones\n",
        )
        for batch in invalid_batches:
            with self.subTest(batch=batch):
                with self.assertRaises(FirewallNftCheckError):
                    check_rollback_batch(batch, runner=runner)
        runner.assert_not_called()

    def test_rejects_empty_rule_line(self):
        runner = mock.Mock()
        with self.assertRaises(FirewallNftCheckError):
            check_rollback_batch(VALID.replace("add table inet router_control_zones\n", "add table inet router_control_zones\n\n"), runner=runner)
        runner.assert_not_called()

    def test_rejects_unquoted_command_separator(self):
        runner = mock.Mock()
        batch = VALID + "add rule inet router_control_zones zone_forward accept; flush ruleset\n"
        with self.assertRaises(FirewallNftCheckError):
            check_rollback_batch(batch, runner=runner)
        runner.assert_not_called()

    def test_allows_semicolon_inside_quoted_comment(self):
        batch = VALID + 'add rule inet router_control_zones zone_forward drop comment "safe; note"\n'
        def runner(argv, **kwargs):
            return subprocess.CompletedProcess(argv, 0, "", "")
        result = check_rollback_batch(batch, runner=runner)
        self.assertTrue(result["checked"])
        self.assertFalse(result["mutated"])

    def test_nonzero_exit_is_failure(self):
        def runner(argv, **kwargs):
            return subprocess.CompletedProcess(argv, 1, "", "syntax error")
        with self.assertRaisesRegex(FirewallNftCheckError, "syntax error"):
            check_rollback_batch(VALID, runner=runner)

    def test_timeout_is_failure(self):
        def runner(argv, **kwargs):
            raise subprocess.TimeoutExpired(argv, kwargs["timeout"])
        with self.assertRaises(FirewallNftCheckError):
            check_rollback_batch(VALID, runner=runner)

    def test_timeout_range_is_strict(self):
        runner = mock.Mock()
        for timeout in (0, 31, True):
            with self.subTest(timeout=timeout):
                with self.assertRaises(FirewallNftCheckError):
                    check_rollback_batch(VALID, runner=runner, timeout=timeout)
        runner.assert_not_called()


    def test_rejects_non_completed_process_runner_result(self):
        runner = mock.Mock(return_value={"returncode": 0, "stdout": "", "stderr": ""})
        with self.assertRaises(FirewallNftCheckError):
            check_rollback_batch(VALID, runner=runner)
        runner.assert_called_once()

    def test_rejects_non_text_runner_output(self):
        runner = mock.Mock(return_value=subprocess.CompletedProcess(
            ["nft", "-c", "-f", "-"], 0, b"", b""
        ))
        with self.assertRaises(FirewallNftCheckError):
            check_rollback_batch(VALID, runner=runner)

    def test_rejects_oversized_stdout_and_stderr(self):
        for stdout, stderr in (
            ("x" * (64 * 1024 + 1), ""),
            ("", "x" * (64 * 1024 + 1)),
        ):
            with self.subTest(stdout_size=len(stdout), stderr_size=len(stderr)):
                runner = mock.Mock(return_value=subprocess.CompletedProcess(
                    ["nft", "-c", "-f", "-"], 0, stdout, stderr
                ))
                with self.assertRaises(FirewallNftCheckError):
                    check_rollback_batch(VALID, runner=runner)


if __name__ == "__main__":
    unittest.main()
