from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path

from lib.firewall_preflight import FirewallPreflightError, validate_nftables_config


class FirewallPreflightTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.config = Path(self.temp.name) / "nftables.conf"
        self.config.write_text("flush ruleset\n", encoding="utf-8")

    def test_valid_config_uses_check_only_command(self) -> None:
        calls = []

        def runner(command, **kwargs):
            calls.append((command, kwargs))
            return subprocess.CompletedProcess(command, 0, "", "")

        result = validate_nftables_config(self.config, runner=runner)
        self.assertTrue(result["valid"])
        self.assertFalse(result["applied"])
        self.assertEqual(calls[0][0], ["nft", "-c", "-f", str(self.config)])
        self.assertEqual(calls[0][1]["timeout"], 15)

    def test_invalid_config_reports_nft_error(self) -> None:
        def runner(command, **kwargs):
            return subprocess.CompletedProcess(command, 1, "", "syntax error")

        with self.assertRaisesRegex(FirewallPreflightError, "syntax error"):
            validate_nftables_config(self.config, runner=runner)

    def test_missing_config_is_rejected_without_running_nft(self) -> None:
        def runner(*args, **kwargs):
            self.fail("nft must not run for a missing config")

        with self.assertRaises(FirewallPreflightError):
            validate_nftables_config(Path(self.temp.name) / "missing.conf", runner=runner)

    def test_symlink_is_rejected(self) -> None:
        link = Path(self.temp.name) / "link.conf"
        link.symlink_to(self.config)

        with self.assertRaises(FirewallPreflightError):
            validate_nftables_config(link)

    def test_empty_config_is_rejected(self) -> None:
        self.config.write_text("", encoding="utf-8")
        with self.assertRaisesRegex(FirewallPreflightError, "prázdný"):
            validate_nftables_config(self.config)

    def test_missing_nft_is_reported(self) -> None:
        def runner(*args, **kwargs):
            raise FileNotFoundError("nft")

        with self.assertRaisesRegex(FirewallPreflightError, "není nainstalován"):
            validate_nftables_config(self.config, runner=runner)

    def test_timeout_is_reported(self) -> None:
        def runner(command, **kwargs):
            raise subprocess.TimeoutExpired(command, kwargs["timeout"])

        with self.assertRaisesRegex(FirewallPreflightError, "časový limit"):
            validate_nftables_config(self.config, runner=runner)


if __name__ == "__main__":
    unittest.main()
