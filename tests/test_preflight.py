import grp
import socket
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from lib.preflight import collect_preflight


class PreflightTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        (self.root / "proc" / "net").mkdir(parents=True)
        (self.root / "sys" / "class" / "net" / "eth0").mkdir(parents=True)
        (self.root / "proc" / "uptime").write_text("1 0\n")
        (self.root / "proc" / "meminfo").write_text("MemTotal: 1 kB\n")
        (self.root / "proc" / "net" / "route").write_text("header\n")
        (self.root / "os-release").write_text('PRETTY_NAME="Debian GNU/Linux 12"\n')
        (self.root / "systemd").mkdir()

    def tearDown(self):
        self.temp.cleanup()

    def test_preflight_is_read_only_and_reports_available_components(self):
        result = collect_preflight(
            os_release_path=self.root / "os-release",
            proc_root=self.root / "proc",
            sys_root=self.root / "sys",
            systemd_path=self.root / "systemd",
            socket_path=self.root / "missing.sock",
            group_lookup=lambda name: SimpleNamespace(gr_gid=1234),
            executable_lookup=lambda name: "/usr/bin/" + name,
            effective_uid=1000,
            peercred_available=True,
        )
        records = {name: (status, detail) for status, name, detail in result}
        self.assertEqual(records["Operační systém"][1], "Debian GNU/Linux 12")
        self.assertEqual(records["Transportní skupina"][0], "OK")
        self.assertEqual(records["Broker socket"][0], "INFO")
        self.assertEqual(records["Síťová rozhraní"][1], "eth0")
        self.assertTrue((self.root / "proc" / "uptime").exists())

    def test_missing_required_command_is_reported_as_failure(self):
        result = collect_preflight(
            os_release_path=self.root / "os-release",
            proc_root=self.root / "proc",
            sys_root=self.root / "sys",
            systemd_path=self.root / "systemd",
            group_lookup=lambda name: SimpleNamespace(gr_gid=1234),
            executable_lookup=lambda name: None if name == "python3" else "/bin/" + name,
            effective_uid=0,
            peercred_available=True,
        )
        records = {name: status for status, name, _ in result}
        self.assertEqual(records["Příkaz python3"], "FAIL")

    def test_missing_transport_group_is_warning_not_crash(self):
        def missing(_name):
            raise KeyError("missing")
        result = collect_preflight(
            os_release_path=self.root / "os-release",
            proc_root=self.root / "proc",
            sys_root=self.root / "sys",
            systemd_path=self.root / "systemd",
            group_lookup=missing,
            executable_lookup=lambda _name: "/bin/tool",
            effective_uid=1000,
            peercred_available=False,
        )
        records = {name: status for status, name, _ in result}
        self.assertEqual(records["Transportní skupina"], "WARN")
        self.assertEqual(records["SO_PEERCRED"], "FAIL")


if __name__ == "__main__":
    unittest.main()
