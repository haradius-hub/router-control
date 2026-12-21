import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from lib.monitoring_exporter import MonitoringError, collect_metrics


class MonitoringExporterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.proc = self.root / "proc"
        self.sys = self.root / "sys"
        self.proc.mkdir()
        (self.proc / "uptime").write_text("1234.50 100.00\n", encoding="ascii")
        (self.proc / "meminfo").write_text(
            "MemTotal:       1000 kB\nMemAvailable:    400 kB\n", encoding="ascii"
        )
        net = self.sys / "class" / "net" / "eth0" / "statistics"
        net.mkdir(parents=True)
        (net / "rx_bytes").write_text("12345\n", encoding="ascii")
        (net / "tx_bytes").write_text("67890\n", encoding="ascii")

    def tearDown(self):
        self.tmp.cleanup()

    def test_exports_uptime_memory_disk_and_network_metrics(self):
        result = collect_metrics(
            proc_root=self.proc, sys_root=self.sys,
            disk_usage=lambda _: SimpleNamespace(total=1000, used=300, free=700),
        )
        self.assertIn("router_control_up 1", result)
        self.assertIn("router_control_uptime_seconds 1234.50", result)
        self.assertIn('router_control_memory_bytes{state="used"} 614400', result)
        self.assertIn('router_control_filesystem_bytes{mountpoint="/",state="free"} 700', result)
        self.assertIn('router_control_network_receive_bytes_total{interface="eth0"} 12345', result)
        self.assertIn('router_control_network_transmit_bytes_total{interface="eth0"} 67890', result)

    def test_escapes_interface_labels(self):
        net = self.sys / "class" / "net" / 'enp"x' / "statistics"
        net.mkdir(parents=True)
        (net / "rx_bytes").write_text("1", encoding="ascii")
        result = collect_metrics(
            proc_root=self.proc, sys_root=self.sys,
            disk_usage=lambda _: SimpleNamespace(total=1, used=0, free=1),
        )
        self.assertIn('interface="enp\\"x"', result)

    def test_missing_proc_data_fails_closed(self):
        (self.proc / "uptime").unlink()
        with self.assertRaises(MonitoringError):
            collect_metrics(
                proc_root=self.proc, sys_root=self.sys,
                disk_usage=lambda _: SimpleNamespace(total=1, used=0, free=1),
            )


if __name__ == "__main__":
    unittest.main()
