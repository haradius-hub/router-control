import tempfile
import unittest
from pathlib import Path

from lib.network_config import build_plan, save_plan
from lib.ppp_peer import (
    PEER_FILE_NAME,
    PEER_MARKER,
    CredentialsError,
    prepare_peer_config,
    render_peer_config,
)
from lib.ppp_secrets import store_credentials


def make_plan(*, vlan_id=None, ipv6_mode="auto", ipv4_mode="pppoe"):
    return build_plan(
        wan_interface="enp1s0",
        wan_mac="02:00:00:00:00:01",
        wan_ipv4_mode=ipv4_mode,
        wan_vlan_id=vlan_id,
        wan_ipv4_address="",
        wan_ipv4_gateway="",
        wan_ipv6_mode=ipv6_mode,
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


class PPPPeerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.ppp_dir = self.root / "ppp"
        self.ppp_dir.mkdir(mode=0o700)
        (self.ppp_dir / "peers").mkdir(mode=0o755)
        self.plan_path = self.root / "ip-plan.json"
        save_plan(self.plan_path, make_plan())
        store_credentials("isp-user", "secret-value", ppp_dir=self.ppp_dir, require_root=False)

    def tearDown(self):
        self.temp.cleanup()

    def test_render_uses_selected_physical_wan_without_vlan(self):
        rendered = render_peer_config(make_plan(), "isp-user")
        self.assertIn('user "isp-user"', rendered)
        self.assertIn("plugin rp-pppoe.so\nenp1s0\n", rendered)
        self.assertIn("mtu 1492\nmru 1492", rendered)
        self.assertIn("+ipv6", rendered)
        self.assertNotIn("secret-value", rendered)

    def test_render_uses_stable_vlan_interface_name(self):
        rendered = render_peer_config(make_plan(vlan_id=848), "isp-user")
        self.assertIn("rc-wan-848", rendered)
        self.assertIn("VLAN 848", rendered)
        self.assertNotIn("\nenp1s0\n", rendered)

    def test_render_omits_ipv6_when_disabled(self):
        rendered = render_peer_config(make_plan(ipv6_mode="disabled"), "isp-user")
        self.assertNotIn("+ipv6", rendered)

    def test_prepare_writes_root_only_profile_without_starting_pppd(self):
        path = prepare_peer_config(self.plan_path, ppp_dir=self.ppp_dir, require_root=False)
        self.assertEqual(path, self.ppp_dir / "peers" / PEER_FILE_NAME)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        content = path.read_text(encoding="utf-8")
        self.assertTrue(content.startswith(PEER_MARKER))
        self.assertIn("plugin rp-pppoe.so", content)
        self.assertNotIn("secret-value", content)

    def test_prepare_refuses_unmanaged_existing_peer_file(self):
        path = self.ppp_dir / "peers" / PEER_FILE_NAME
        path.write_text("# manually configured\n", encoding="utf-8")
        with self.assertRaises(CredentialsError):
            prepare_peer_config(self.plan_path, ppp_dir=self.ppp_dir, require_root=False)
        self.assertEqual(path.read_text(encoding="utf-8"), "# manually configured\n")

    def test_prepare_refuses_symlink_peer_file(self):
        path = self.ppp_dir / "peers" / PEER_FILE_NAME
        target = self.root / "outside"
        target.write_text("do not modify\n", encoding="utf-8")
        path.symlink_to(target)
        with self.assertRaises(CredentialsError):
            prepare_peer_config(self.plan_path, ppp_dir=self.ppp_dir, require_root=False)
        self.assertEqual(target.read_text(encoding="utf-8"), "do not modify\n")

    def test_direct_script_imports_and_displays_help(self):
        script = Path(__file__).resolve().parents[1] / "lib" / "ppp_peer.py"
        import subprocess
        import sys
        result = subprocess.run(
            [sys.executable, str(script), "--help"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("prepare", result.stdout)

    def test_prepare_requires_saved_credentials(self):
        (self.ppp_dir / "pap-secrets").unlink()
        with self.assertRaises(CredentialsError):
            prepare_peer_config(self.plan_path, ppp_dir=self.ppp_dir, require_root=False)

    def test_prepare_rejects_non_pppoe_plan(self):
        save_plan(self.plan_path, make_plan(ipv4_mode="dhcp"))
        with self.assertRaises(CredentialsError):
            prepare_peer_config(self.plan_path, ppp_dir=self.ppp_dir, require_root=False)


if __name__ == "__main__":
    unittest.main()
