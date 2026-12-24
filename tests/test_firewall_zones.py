import unittest
from lib.firewall_zones import validate_zones, render_zones\nfrom lib.firewall_zones_ownership import OWNER_MARKER

def sample():
    return {"schema_version":1,"zones":[
      {"name":"lan","interface":"enp2s0","ipv4_network":"192.168.50.0/24"},
      {"name":"guest","interface":"enp3s0","ipv4_network":"192.168.60.0/24","ipv6_prefix":"fd42:60::/64"},
      {"name":"wan","interface":"enp1s0","ipv4_network":"198.51.100.0/24"}],
      "rules":[{"from":"lan","to":"wan","action":"allow","protocol":"tcp","ports":[80,443],"description":"Web"},
               {"from":"guest","to":"wan","action":"allow","protocol":"any"}]}

class FirewallZonesTests(unittest.TestCase):
    def test_valid_policy(self): self.assertEqual(validate_zones(sample()),[])
    def test_valid_management_access(self):
        p=sample(); p["management_access"]={"interface":"enp2s0","source_network":"192.168.50.10/32","protocol":"tcp","port":22}
        self.assertEqual(validate_zones(p),[])
    def test_reject_invalid_management_access(self):
        p=sample(); p["management_access"]={"interface":"bad interface","source_network":"192.168.50.10/24","protocol":"icmp","port":70000}
        self.assertTrue(validate_zones(p))
    def test_default_deny_and_allow_rules(self):
        out=render_zones(sample())
        self.assertIn("chain zone_forward",out); self.assertIn("        # default deny",out)\n        self.assertIn(OWNER_MARKER, out)
        self.assertIn("        drop",out)
        self.assertNotIn("hook forward",out); self.assertNotIn("policy drop",out)
        self.assertIn('iifname "enp2s0" oifname "enp1s0" tcp dport { 80, 443 } accept',out)
        self.assertIn('iifname "enp3s0" oifname "enp1s0" accept',out)
        self.assertNotIn("flush ruleset",out)
    def test_reject_duplicate_interface(self):
        p=sample(); p["zones"][1]["interface"]="enp2s0"; self.assertTrue(validate_zones(p))
    def test_reject_unknown_zone(self):
        p=sample(); p["rules"][0]["to"]="missing"; self.assertTrue(validate_zones(p))
    def test_reject_same_zone_rule(self):
        p=sample(); p["rules"][0]["to"]="lan"; self.assertTrue(validate_zones(p))
    def test_reject_bad_ports(self):
        p=sample(); p["rules"][0]["ports"]=[0,70000]; self.assertTrue(validate_zones(p))
    def test_reject_ports_for_any_protocol(self):
        p=sample(); p["rules"][1]["ports"]=[53]; self.assertTrue(validate_zones(p))
    def test_reject_unsupported_action(self):
        p=sample(); p["rules"][0]["action"]="deny"; self.assertTrue(validate_zones(p))
    def test_reject_bad_network(self):
        p=sample(); p["zones"][0]["ipv4_network"]="192.168.50.1/24"; self.assertTrue(validate_zones(p))
    def test_reject_bad_ipv6_prefix(self):
        p=sample(); p["zones"][1]["ipv6_prefix"]="fd42::/48"; self.assertTrue(validate_zones(p))
    def test_reject_overlapping_ipv4_zones(self):
        p=sample(); p["zones"][1]["ipv4_network"]="192.168.50.128/25"
        self.assertTrue(any("překrývá" in e for e in validate_zones(p)))
    def test_reject_overlapping_ipv6_zones(self):
        p=sample(); p["zones"][0]["ipv6_prefix"]="fd42:60::/64"
        self.assertTrue(any("překrývá" in e for e in validate_zones(p)))
    def test_reject_unsafe_rule_description(self):
        p=sample(); p["rules"][0]["description"]='web"'+chr(10)+'accept'
        self.assertTrue(validate_zones(p))
    def test_invalid_policy_not_rendered(self):
        p=sample(); p["rules"][0]["from"]="missing"
        with self.assertRaises(ValueError): render_zones(p)

if __name__=="__main__": unittest.main()
