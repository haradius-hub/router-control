from __future__ import annotations
import os, subprocess, sys, tempfile, unittest
from pathlib import Path
from lib.firewall_policy import build_policy, load_policy, render_nftables, save_policy, validate_policy

def sample(**overrides):
    values = {"wan_interface":"enp1s0","lan_interface":"enp2s0",
      "lan_ipv4_network":"192.168.50.0/24","lan_ipv6_prefix":"fd42:1234:5678:50::/64"}
    values.update(overrides)
    return build_policy(**values)

class FirewallPolicyTests(unittest.TestCase):
    def test_valid_dual_stack_policy(self): self.assertEqual(validate_policy(sample()), [])
    def test_render_has_default_drop_state_and_nat(self):
        out=render_nftables(sample())
        self.assertIn("policy drop",out); self.assertIn("ct state established,related accept",out)
        self.assertIn('iifname "enp2s0" oifname "enp1s0"',out)
        self.assertIn("ip6 saddr fd42:1234:5678:50::/64 accept",out)
        self.assertIn("masquerade",out); self.assertNotIn("flush ruleset",out)
    def test_disabled_forwarding_omits_allow_and_nat(self):
        out=render_nftables(sample(allow_lan_to_wan=False,masquerade_ipv4=False))
        self.assertNotIn('iifname "enp2s0" oifname "enp1s0"',out); self.assertNotIn("masquerade",out)
    def test_reject_same_wan_lan(self): self.assertTrue(validate_policy(sample(lan_interface="enp1s0")))
    def test_reject_invalid_interface(self): self.assertTrue(validate_policy(sample(wan_interface="bad iface")))
    def test_reject_non_network_ipv4(self): self.assertTrue(validate_policy(sample(lan_ipv4_network="192.168.50.1/24")))
    def test_reject_invalid_ipv6_prefix(self): self.assertTrue(validate_policy(sample(lan_ipv6_prefix="fd42::/48")))
    def test_reject_masquerade_without_forwarding(self):
        self.assertTrue(validate_policy(sample(allow_lan_to_wan=False,masquerade_ipv4=True)))
    def test_reject_unknown_schema(self):
        p=sample(); p["schema_version"]=9; self.assertTrue(validate_policy(p))
    def test_atomic_save_load_permissions(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"policy"/"firewall-policy.json"; policy=sample(); save_policy(p,policy)
            self.assertEqual(load_policy(p),policy); self.assertEqual(p.stat().st_mode&0o777,0o600)
            self.assertEqual(p.parent.stat().st_mode&0o777,0o700)
    def test_reject_symlink_load(self):
        with tempfile.TemporaryDirectory() as d:
            target=Path(d)/"target.json"; link=Path(d)/"link.json"; save_policy(target,sample())
            link.symlink_to(target)
            with self.assertRaises(ValueError): load_policy(link)
    def test_cli_create_render(self):
        script=Path(__file__).resolve().parents[1]/"lib"/"firewall_policy.py"
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"policy.json"
            create=subprocess.run([sys.executable,str(script),"create",str(p),"--wan-interface","enp1s0",
              "--lan-interface","enp2s0","--lan-ipv4-network","192.168.50.0/24",
              "--lan-ipv6-prefix","fd42:1234:5678:50::/64"],capture_output=True,text=True)
            self.assertEqual(create.returncode,0,create.stdout+create.stderr)
            render=subprocess.run([sys.executable,str(script),"render",str(p)],capture_output=True,text=True)
            self.assertEqual(render.returncode,0,render.stdout+render.stderr)
            self.assertIn("table inet router_control_filter",render.stdout)

if __name__=="__main__": unittest.main()
