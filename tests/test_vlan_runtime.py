import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from lib.network_config import build_plan, save_plan
from lib.vlan_runtime import VLANError, create_vlan, inspect_vlan, remove_vlan


def sample_plan(vlan_id=848):
    return build_plan(
        wan_interface="enp1s0", wan_mac="02:00:00:00:00:01",
        wan_ipv4_mode="pppoe", wan_vlan_id=vlan_id,
        wan_ipv4_address="", wan_ipv4_gateway="",
        wan_ipv6_mode="auto", wan_ipv6_address="", wan_ipv6_gateway="",
        lan_interfaces=["enp2s0"], lan_macs=["02:00:00:00:00:02"],
        lan_ipv4_address="192.168.50.1/24",
        dhcp4_start="192.168.50.100", dhcp4_end="192.168.50.200",
        lan_ipv6_mode="off", lan_ipv6_prefix="",
    )


class FakeIP:
    def __init__(self):
        self.links = {}
        self.commands = []
        self.fail_set_up = False

    def __call__(self, command, **kwargs):
        self.commands.append(command)
        if command[:5] == ["ip", "-j", "-d", "link", "show"]:
            name = command[-1]
            info = self.links.get(name)
            return subprocess.CompletedProcess(command, 0 if info else 1,
                                                json.dumps([info]) if info else "", "")
        if command[:4] == ["ip", "link", "add", "link"]:
            parent = command[4]
            name = command[6]
            vlan_id = int(command[-1])
            self.links[name] = {
                "ifname": name, "link": parent,
                "linkinfo": {"info_kind": "vlan", "info_data": {"id": vlan_id}},
            }
            return subprocess.CompletedProcess(command, 0, "", "")
        if command[:4] == ["ip", "link", "set", "dev"]:
            if self.fail_set_up:
                return subprocess.CompletedProcess(command, 1, "", "simulated failure")
            return subprocess.CompletedProcess(command, 0, "", "")
        if command[:4] == ["ip", "link", "delete", "dev"]:
            self.links.pop(command[-1], None)
            return subprocess.CompletedProcess(command, 0, "", "")
        return subprocess.CompletedProcess(command, 1, "", "unexpected command")


class VLANRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.plan = self.root / "ip-plan.json"
        save_plan(self.plan, sample_plan())
        self.sysfs = self.root / "sys-class-net"
        wan = self.sysfs / "enp1s0"
        wan.mkdir(parents=True)
        (wan / "device").mkdir()
        (wan / "address").write_text("02:00:00:00:00:01", encoding="ascii")
        self.state = self.root / "state" / "managed-vlans.json"
        self.ip = FakeIP()

    def tearDown(self):
        self.temp.cleanup()

    def create(self):
        return create_vlan(self.plan, state_path=self.state, sysfs_root=self.sysfs,
                           runner=self.ip, require_root=False)

    def remove(self):
        return remove_vlan(self.plan, state_path=self.state, sysfs_root=self.sysfs,
                           runner=self.ip, require_root=False)

    def test_create_vlan_and_record_ownership(self):
        self.assertIn("byla vytvořena", self.create())
        state = json.loads(self.state.read_text(encoding="utf-8"))
        self.assertEqual(state["interface"], "rc-wan-848")
        self.assertEqual(state["parent"], "enp1s0")
        self.assertEqual(state["vlan_id"], 848)
        self.assertEqual(self.state.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.ip.commands[-1], ["ip", "link", "set", "dev", "rc-wan-848", "up"])

    def test_create_refuses_existing_unmanaged_vlan(self):
        self.ip.links["rc-wan-848"] = {
            "ifname": "rc-wan-848", "link": "enp1s0",
            "linkinfo": {"info_kind": "vlan", "info_data": {"id": 848}},
        }
        with self.assertRaises(VLANError):
            self.create()
        self.assertEqual(len(self.ip.commands), 1)
        self.assertFalse(self.state.exists())

    def test_remove_only_deletes_owned_vlan(self):
        self.create()
        self.assertIn("byla odstraněna", self.remove())
        self.assertNotIn("rc-wan-848", self.ip.links)
        self.assertFalse(self.state.exists())

    def test_remove_refuses_unowned_vlan(self):
        self.ip.links["rc-wan-848"] = {
            "ifname": "rc-wan-848", "link": "enp1s0",
            "linkinfo": {"info_kind": "vlan", "info_data": {"id": 848}},
        }
        with self.assertRaises(VLANError):
            self.remove()
        self.assertIn("rc-wan-848", self.ip.links)

    def test_remove_refuses_vlan_with_changed_parent_or_id(self):
        self.create()
        self.ip.links["rc-wan-848"]["link"] = "enp3s0"
        with self.assertRaises(VLANError):
            self.remove()
        self.assertIn("rc-wan-848", self.ip.links)
        self.assertTrue(self.state.exists())

    def test_create_rolls_back_after_link_activation_failure(self):
        self.ip.fail_set_up = True
        with self.assertRaises(VLANError):
            self.create()
        self.assertNotIn("rc-wan-848", self.ip.links)
        self.assertFalse(self.state.exists())

    def test_create_rejects_changed_physical_mac(self):
        (self.sysfs / "enp1s0" / "address").write_text("02:00:00:00:00:99", encoding="ascii")
        with self.assertRaises(VLANError):
            self.create()
        self.assertEqual(self.ip.commands, [])

    def test_inspect_reports_unmanaged_existing_vlan(self):
        self.ip.links["rc-wan-848"] = {
            "ifname": "rc-wan-848", "link": "enp1s0",
            "linkinfo": {"info_kind": "vlan", "info_data": {"id": 848}},
        }
        result = inspect_vlan(self.plan, state_path=self.state, sysfs_root=self.sysfs,
                              runner=self.ip, require_root=False)
        self.assertTrue(result["exists"])
        self.assertTrue(result["matches_plan"])
        self.assertFalse(result["managed"])

    def test_cli_requires_confirmation(self):
        import subprocess as sp
        import sys
        script = Path(__file__).resolve().parents[1] / "lib" / "vlan_runtime.py"
        result = sp.run([sys.executable, str(script), "create", str(self.plan)],
                        capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn("--confirm", result.stdout)


if __name__ == "__main__":
    unittest.main()
