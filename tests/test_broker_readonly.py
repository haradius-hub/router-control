import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from lib.broker_readonly import collect_diagnostics, collect_status

class BrokerReadonlyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.proc = self.root / "proc"
        self.sys = self.root / "sys"
        (self.proc / "net").mkdir(parents=True)
        iface = self.sys / "class" / "net" / "enp1s0"
        iface.mkdir(parents=True)
        (self.proc / "uptime").write_text("123.50 20.0\n", encoding="ascii")
        (self.proc / "meminfo").write_text("MemTotal: 1000 kB\nMemAvailable: 400 kB\n", encoding="ascii")
        (iface / "operstate").write_text("up\n", encoding="ascii")
        (self.proc / "net" / "route").write_text(
            "Iface Destination Gateway Flags RefCnt Use Metric Mask\n"
            "enp1s0 00000000 0101A8C0 0003 0 0 100 00000000\n", encoding="ascii")
        (self.proc / "net" / "arp").write_text(
            "IP address HW type Flags HW address Mask Device\n"
            "192.168.1.1 0x1 0x2 aa:bb:cc:dd:ee:ff * enp1s0\n", encoding="ascii")
    def tearDown(self):
        self.temp.cleanup()
    def test_status_is_read_only_snapshot(self):
        result = collect_status(proc_root=self.proc, sys_root=self.sys,
            disk_usage=lambda _: SimpleNamespace(total=1000, used=300, free=700))
        self.assertIn("Provozní doba (s): 123.50", result)
        self.assertIn("RAM dostupná (B): 409600", result)
        self.assertIn("enp1s0: up", result)
    def test_diagnostics_reports_routes_and_neighbours(self):
        result = collect_diagnostics(proc_root=self.proc)
        self.assertIn("brána=192.168.1.1", result)
        self.assertIn("MAC=aa:bb:cc:dd:ee:ff", result)
    def test_diagnostics_fails_closed_when_route_table_missing(self):
        (self.proc / "net" / "route").unlink()
        with self.assertRaises(ValueError):
            collect_diagnostics(proc_root=self.proc)

if __name__ == "__main__":
    unittest.main()
