import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from lib.network_config import build_plan, save_plan
from lib.network_preflight import NetworkPreflightError, inspect_lan_bridge_readiness


def sample_plan():
    return build_plan(
        wan_interface="enp1s0", wan_mac="02:00:00:00:00:01",
        wan_ipv4_mode="dhcp", wan_ipv4_address="", wan_ipv4_gateway="",
        wan_ipv6_mode="auto", wan_ipv6_address="", wan_ipv6_gateway="",
        lan_interfaces=["enp2s0", "enp3s0"],
        lan_macs=["02:00:00:00:00:02", "02:00:00:00:00:03"],
        lan_ipv4_address="192.168.50.1/24",
        dhcp4_start="192.168.50.100", dhcp4_end="192.168.50.200",
        lan_ipv6_mode="off", lan_ipv6_prefix="",
    )


class FakeIP:
    def __init__(self):
        self.links = [
            {"ifname": "enp1s0", "flags": ["BROADCAST", "MULTICAST", "UP"]},
            {"ifname": "enp2s0", "flags": ["BROADCAST", "MULTICAST"]},
            {"ifname": "enp3s0", "flags": ["BROADCAST", "MULTICAST"]},
        ]
        self.addresses = {}
        self.routes = []
        self.commands = []

    def __call__(self, command, **kwargs):
        self.commands.append(command)
        if command == ["ip", "-j", "-d", "link", "show"]:
            return subprocess.CompletedProcess(command, 0, json.dumps(self.links), "")
        if command[:5] == ["ip", "-j", "address", "show", "dev"]:
            iface = command[-1]
            return subprocess.CompletedProcess(command, 0,
                json.dumps([{"ifname": iface, "addr_info": self.addresses.get(iface, [])}]), "")
        if command == ["ip", "-j", "route", "show", "table", "all"]:
            return subprocess.CompletedProcess(command, 0, json.dumps(self.routes), "")
        return subprocess.CompletedProcess(command, 1, "", "unexpected command")


class NetworkPreflightTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.plan = self.root / "ip-plan.json"
        save_plan(self.plan, sample_plan())
        self.sysfs = self.root / "sys"
        for iface, mac in (
            ("enp1s0", "02:00:00:00:00:01"),
            ("enp2s0", "02:00:00:00:00:02"),
            ("enp3s0", "02:00:00:00:00:03"),
        ):
            path = self.sysfs / iface
            (path / "device").mkdir(parents=True)
            (path / "address").write_text(mac, encoding="ascii")
        self.ip = FakeIP()

    def tearDown(self):
        self.temp.cleanup()

    def inspect(self):
        return inspect_lan_bridge_readiness(self.plan, sysfs_root=self.sysfs, runner=self.ip)

    def test_valid_down_physical_lan_ports_are_ready_without_mutation(self):
        result = self.inspect()
        self.assertTrue(result["ready"])
        self.assertFalse(result["applied"])
        self.assertEqual(len(result["report"]), 3)
        self.assertEqual(len(self.ip.commands), 4)
        self.assertFalse(any(command[:3] == ["ip", "link", "set"] for command in self.ip.commands))

    def test_wan_mac_mismatch_blocks_readiness(self):
        (self.sysfs / "enp1s0" / "address").write_text("02:00:00:00:00:99", encoding="ascii")
        result = self.inspect()
        self.assertFalse(result["ready"])
        self.assertTrue(any("WAN" in item and "enp1s0" in item and "MAC" in item for item in result["errors"]))

    def test_lan_mac_mismatch_blocks_readiness(self):
        (self.sysfs / "enp2s0" / "address").write_text("02:00:00:00:00:99", encoding="ascii")
        result = self.inspect()
        self.assertFalse(result["ready"])
        self.assertTrue(any("neodpovídá" in item for item in result["errors"]))

    def test_already_mastered_port_blocks_readiness(self):
        self.ip.links[1]["master"] = "br0"
        result = self.inspect()
        self.assertFalse(result["ready"])
        self.assertTrue(any("nadřazenému" in item for item in result["errors"]))

    def test_existing_bridge_name_is_never_adopted(self):
        self.ip.links.append({"ifname": "rc-lan0", "flags": ["UP"],
                              "linkinfo": {"info_kind": "bridge"}})
        result = self.inspect()
        self.assertFalse(result["ready"])
        self.assertTrue(any("rc-lan0" in item for item in result["errors"]))

    def test_existing_addresses_block_bridge_readiness(self):
        self.ip.addresses["enp2s0"] = [
            {"family": "inet", "local": "192.0.2.10", "prefixlen": 24}
        ]
        result = self.inspect()
        self.assertFalse(result["ready"])
        self.assertTrue(any("přiřazené adresy" in item for item in result["errors"]))

    def test_admin_up_lan_port_blocks_bridge_readiness(self):
        self.ip.links[1]["flags"].append("UP")
        result = self.inspect()
        self.assertFalse(result["ready"])
        self.assertTrue(any("administrativně UP" in item for item in result["errors"]))

    def test_route_through_lan_port_blocks_bridge_readiness(self):
        self.ip.routes = [{"dst": "default", "dev": "enp2s0", "gateway": "192.168.50.254"}]
        result = self.inspect()
        self.assertFalse(result["ready"])
        self.assertTrue(any("použit v routě default" in item for item in result["errors"]))

    def test_invalid_ip_json_fails_closed(self):
        class Broken:
            def __call__(self, command, **kwargs):
                return subprocess.CompletedProcess(command, 0, "not-json", "")
        with self.assertRaises(NetworkPreflightError):
            inspect_lan_bridge_readiness(self.plan, sysfs_root=self.sysfs, runner=Broken())


if __name__ == "__main__":
    unittest.main()
