import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from lib.network_config import build_plan, load_plan, save_plan, validate_plan


def sample_plan(**overrides):
    values = {
        "wan_interface": "enp1s0",
        "wan_mac": "02:00:00:00:00:01",
        "wan_ipv4_mode": "dhcp",
        "wan_ipv4_address": "",
        "wan_ipv4_gateway": "",
        "wan_ipv6_mode": "auto",
        "wan_ipv6_address": "",
        "wan_ipv6_gateway": "",
        "lan_interfaces": ["enp2s0", "enp3s0"],
        "lan_macs": ["02:00:00:00:00:02", "02:00:00:00:00:03"],
        "lan_ipv4_address": "192.168.50.1/24",
        "dhcp4_start": "192.168.50.100",
        "dhcp4_end": "192.168.50.200",
        "lan_ipv6_mode": "slaac",
        "lan_ipv6_prefix": "fd42:1234:5678:50::/64",
    }
    values.update(overrides)
    return build_plan(**values)


class NetworkConfigTests(unittest.TestCase):
    def test_valid_dual_stack_plan(self):
        self.assertEqual(validate_plan(sample_plan()), [])

    def test_valid_pppoe_without_credentials_in_plan(self):
        plan = sample_plan(wan_ipv4_mode="pppoe", wan_ipv6_mode="auto")
        self.assertEqual(validate_plan(plan), [])
        self.assertNotIn("username", plan["wan"])
        self.assertNotIn("password", plan["wan"])

    def test_pppoe_vlan_is_optional_and_validated(self):
        self.assertEqual(validate_plan(sample_plan(wan_ipv4_mode="pppoe", wan_vlan_id=848)), [])
        for invalid in (0, 4095, "848", True):
            with self.subTest(vlan_id=invalid):
                errors = validate_plan(sample_plan(wan_vlan_id=invalid))
                self.assertTrue(any("VLAN ID" in error for error in errors))

    def test_pppoe_rejects_physical_static_ipv6(self):
        errors = validate_plan(sample_plan(
            wan_ipv4_mode="pppoe", wan_ipv6_mode="static",
            wan_ipv6_address="2001:db8:1::10/64", wan_ipv6_gateway="2001:db8:1::1",
        ))
        self.assertTrue(any("PPPoE" in error for error in errors))

    def test_static_ipv4_and_ipv6_wan(self):
        plan = sample_plan(
            wan_ipv4_mode="static",
            wan_ipv4_address="198.51.100.10/24",
            wan_ipv4_gateway="198.51.100.1",
            wan_ipv6_mode="static",
            wan_ipv6_address="2001:db8:1::10/64",
            wan_ipv6_gateway="2001:db8:1::1",
        )
        self.assertEqual(validate_plan(plan), [])

    def test_reject_same_wan_and_lan_interface(self):
        errors = validate_plan(sample_plan(wan_interface="enp2s0"))
        self.assertTrue(any("současně WAN a LAN" in error for error in errors))

    def test_reject_missing_lan_mac(self):
        errors = validate_plan(sample_plan(lan_macs=["02:00:00:00:00:02"]))
        self.assertTrue(any("Počet LAN MAC" in error for error in errors))

    def test_reject_invalid_mac(self):
        errors = validate_plan(sample_plan(wan_mac="not-a-mac"))
        self.assertTrue(any("neplatná MAC" in error for error in errors))

    def test_reject_duplicate_lan_interface(self):
        errors = validate_plan(sample_plan(lan_interfaces=["enp2s0", "enp2s0"]))
        self.assertTrue(any("uvedeno vícekrát" in error for error in errors))

    def test_reject_invalid_interface_name(self):
        errors = validate_plan(sample_plan(wan_interface="invalid interface"))
        self.assertTrue(any("neplatný název" in error for error in errors))

    def test_reject_overlapping_static_ipv4(self):
        errors = validate_plan(sample_plan(
            wan_ipv4_mode="static",
            wan_ipv4_address="192.168.50.10/24",
            wan_ipv4_gateway="192.168.50.1",
        ))
        self.assertTrue(any("IPv4 podsítě se překrývají" in error for error in errors))

    def test_reject_dhcp_outside_lan(self):
        errors = validate_plan(sample_plan(dhcp4_start="192.168.51.100"))
        self.assertTrue(any("DHCPv4" in error for error in errors))

    def test_reject_dhcp_range_including_router(self):
        errors = validate_plan(sample_plan(dhcp4_start="192.168.50.1"))
        self.assertTrue(any("DHCPv4" in error for error in errors))

    def test_reject_reversed_dhcp_range(self):
        errors = validate_plan(sample_plan(
            dhcp4_start="192.168.50.200", dhcp4_end="192.168.50.100"
        ))
        self.assertTrue(any("začátek DHCP rozsahu" in error for error in errors))

    def test_reject_non_64_slaac_prefix(self):
        errors = validate_plan(sample_plan(lan_ipv6_prefix="fd42:1234:5678::/56"))
        self.assertTrue(any("vyžadován prefix /64" in error for error in errors))

    def test_reject_overlapping_static_ipv6(self):
        errors = validate_plan(sample_plan(
            wan_ipv6_mode="static",
            wan_ipv6_address="fd42:1234:5678:50::2/64",
            wan_ipv6_gateway="fd42:1234:5678:50::1",
        ))
        self.assertTrue(any("IPv6 prefixy se překrývají" in error for error in errors))

    def test_off_ipv6_requires_empty_prefix(self):
        errors = validate_plan(sample_plan(
            lan_ipv6_mode="off", lan_ipv6_prefix="fd42:1234:5678:50::/64"
        ))
        self.assertTrue(any("prefix musí být prázdný" in error for error in errors))

    def test_atomic_save_and_load_permissions(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "network" / "ip-plan.json"
            plan = sample_plan()
            save_plan(path, plan)
            self.assertEqual(load_plan(path), plan)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(path.parent.stat().st_mode & 0o777, 0o700)

    def test_reject_symlink_on_load(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "link.json"
            target = Path(directory) / "target.json"
            save_plan(target, sample_plan())
            path.symlink_to(target)
            with self.assertRaises(ValueError):
                load_plan(path)

    def test_reject_insecure_file_permissions(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "plan.json"
            save_plan(path, sample_plan())
            os.chmod(path, 0o644)
            with self.assertRaises(ValueError):
                load_plan(path)

    def test_direct_cli_create_and_validate(self):
        script = Path(__file__).resolve().parents[1] / "lib" / "network_config.py"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "ip-plan.json"
            create = subprocess.run(
                [
                    sys.executable, str(script), "create", str(path),
                    "--wan-interface", "enp1s0",
                    "--wan-mac", "02:00:00:00:00:01",
                    "--wan-ipv4-mode", "pppoe",
                    "--wan-vlan-id", "848",
                    "--wan-ipv6-mode", "auto",
                    "--lan-interfaces", "enp2s0,enp3s0",
                    "--lan-macs", "02:00:00:00:00:02,02:00:00:00:00:03",
                    "--lan-ipv4-address", "192.168.50.1/24",
                    "--dhcp4-start", "192.168.50.100",
                    "--dhcp4-end", "192.168.50.200",
                    "--lan-ipv6-mode", "slaac",
                    "--lan-ipv6-prefix", "fd42:1234:5678:50::/64",
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(create.returncode, 0, create.stdout + create.stderr)
            saved_plan = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(saved_plan["wan"]["ipv4_mode"], "pppoe")
            self.assertEqual(saved_plan["wan"]["vlan_id"], 848)
            self.assertNotIn("username", saved_plan["wan"])
            self.assertNotIn("password", saved_plan["wan"])
            check = subprocess.run(
                [sys.executable, str(script), "validate", str(path)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(check.returncode, 0, check.stdout + check.stderr)

    def test_reject_unknown_schema(self):
        plan = sample_plan()
        plan["schema_version"] = 99
        self.assertTrue(validate_plan(plan))


if __name__ == "__main__":
    unittest.main()
