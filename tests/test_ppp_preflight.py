import tempfile
import unittest
from pathlib import Path

from lib.network_config import build_plan, save_plan
from lib.ppp_peer import prepare_peer_config
from lib.ppp_preflight import format_report, run_preflight
from lib.ppp_secrets import store_credentials


def make_plan(*, vlan_id=None):
    return build_plan(
        wan_interface="enp1s0",
        wan_mac="02:00:00:00:00:01",
        wan_ipv4_mode="pppoe",
        wan_vlan_id=vlan_id,
        wan_ipv4_address="",
        wan_ipv4_gateway="",
        wan_ipv6_mode="auto",
        wan_ipv6_address="",
        wan_ipv6_gateway="",
        lan_interfaces=["enp2s0"],
        lan_macs=["02:00:00:00:00:02"],
        lan_ipv4_address="192.168.50.1/24",
        dhcp4_start="192.168.50.100",
        dhcp4_end="192.168.50.200",
        lan_ipv6_mode="off",
        lan_ipv6_prefix="",
    )


class PPPPreflightTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.ppp_dir = self.root / "ppp"
        self.ppp_dir.mkdir(mode=0o700)
        (self.ppp_dir / "peers").mkdir(mode=0o755)
        self.plan_path = self.root / "ip-plan.json"
        save_plan(self.plan_path, make_plan())
        store_credentials("isp-user", "secret-value", ppp_dir=self.ppp_dir, require_root=False)
        prepare_peer_config(self.plan_path, ppp_dir=self.ppp_dir, require_root=False)

        self.sysfs = self.root / "sys-class-net"
        wan = self.sysfs / "enp1s0"
        wan.mkdir(parents=True)
        (wan / "device").mkdir()
        (wan / "address").write_text("02:00:00:00:00:01", encoding="ascii")
        (wan / "carrier").write_text("1", encoding="ascii")

        self.pppd = self.root / "pppd"
        self.pppd.write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
        self.pppd.chmod(0o755)
        self.plugin = self.root / "rp-pppoe.so"
        self.plugin.write_bytes(b"test plugin placeholder")
        self.proc_vlan = self.root / "proc-net-vlan"
        self.proc_vlan.mkdir()

    def tearDown(self):
        self.temp.cleanup()

    def check(self, **kwargs):
        options = {
            "ppp_dir": self.ppp_dir,
            "sysfs_root": self.sysfs,
            "proc_vlan_root": self.proc_vlan,
            "pppd_path": self.pppd,
            "plugin_paths": [self.plugin],
            "require_root": False,
        }
        options.update(kwargs)
        return run_preflight(self.plan_path, **options)

    def test_complete_non_vlan_setup_passes(self):
        checks = self.check()
        self.assertFalse(any(item.status == "FAIL" for item in checks))
        self.assertTrue(any(item.label == "PPP peer profil" and item.status == "PASS" for item in checks))
        self.assertIn("Nebyl spuštěn pppd", format_report(checks))

    def test_changed_wan_mac_fails(self):
        (self.sysfs / "enp1s0" / "address").write_text("02:00:00:00:00:99", encoding="ascii")
        checks = self.check()
        self.assertTrue(any(item.label == "Identita WAN portu" and item.status == "FAIL" for item in checks))

    def test_missing_pppd_and_plugin_fail(self):
        checks = self.check(pppd_path=self.root / "missing-pppd", plugin_paths=[])
        labels = {item.label for item in checks if item.status == "FAIL"}
        self.assertIn("pppd", labels)
        self.assertIn("rp-pppoe plugin", labels)

    def test_vlan_id_and_parent_are_checked(self):
        save_plan(self.plan_path, make_plan(vlan_id=848))
        prepare_peer_config(self.plan_path, ppp_dir=self.ppp_dir, require_root=False)
        (self.proc_vlan / "rc-wan-848").write_text(
            "rc-wan-848  VID: 848  REORDER_HDR: 1\nDevice: enp1s0\n",
            encoding="ascii",
        )
        checks = self.check()
        self.assertTrue(any(item.label == "WAN VLAN" and item.status == "PASS" for item in checks))

        (self.proc_vlan / "rc-wan-848").write_text(
            "rc-wan-848  VID: 848  REORDER_HDR: 1\nDevice: enp3s0\n",
            encoding="ascii",
        )
        checks = self.check()
        self.assertTrue(any(item.label == "WAN VLAN" and item.status == "FAIL" for item in checks))

    def test_modified_peer_profile_fails(self):
        peer = self.ppp_dir / "peers" / "router-control"
        peer.write_text(peer.read_text(encoding="utf-8") + "# manual change\n", encoding="utf-8")
        checks = self.check()
        self.assertTrue(any(item.label == "PPP peer profil" and item.status == "FAIL" for item in checks))

    def test_peer_profile_with_unsafe_permissions_fails(self):
        peer = self.ppp_dir / "peers" / "router-control"
        peer.chmod(0o644)
        checks = self.check()
        self.assertTrue(any(item.label == "PPP peer profil" and item.status == "FAIL" for item in checks))

    def test_direct_script_imports_and_displays_help(self):
        import subprocess
        import sys
        script = Path(__file__).resolve().parents[1] / "lib" / "ppp_preflight.py"
        result = subprocess.run(
            [sys.executable, str(script), "--help"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("read-only", result.stdout.lower())


if __name__ == "__main__":
    unittest.main()
