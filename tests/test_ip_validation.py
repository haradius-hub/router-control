import unittest

from lib.ip_validation import (
    networks_overlap,
    parse_interface,
    parse_network,
    validate_gateway,
)


class IPValidationTests(unittest.TestCase):
    def test_parse_ipv4_interface(self):
        value = parse_interface("192.0.2.10/24", version=4)
        self.assertEqual(str(value.ip), "192.0.2.10")
        self.assertEqual(str(value.network), "192.0.2.0/24")

    def test_parse_ipv6_interface(self):
        value = parse_interface("2001:db8:1::10/64", version=6)
        self.assertEqual(value.version, 6)
        self.assertEqual(str(value.network), "2001:db8:1::/64")

    def test_reject_wrong_family(self):
        with self.assertRaises(ValueError):
            parse_network("2001:db8::/32", version=4)
        with self.assertRaises(ValueError):
            parse_interface("192.0.2.1/24", version=6)

    def test_reject_network_with_host_bits(self):
        with self.assertRaises(ValueError):
            parse_network("192.0.2.7/24")

    def test_overlap_ipv4(self):
        self.assertTrue(networks_overlap("192.0.2.0/24", "192.0.2.128/25"))
        self.assertFalse(networks_overlap("192.0.2.0/24", "198.51.100.0/24"))

    def test_overlap_ipv6(self):
        self.assertTrue(networks_overlap("2001:db8::/32", "2001:db8:1::/48"))
        self.assertFalse(networks_overlap("2001:db8::/32", "2001:db9::/32"))

    def test_mixed_family_does_not_overlap(self):
        self.assertFalse(networks_overlap("192.0.2.0/24", "2001:db8::/32"))

    def test_valid_ipv4_gateway(self):
        self.assertEqual(
            str(validate_gateway("192.0.2.1", "192.0.2.10/24")),
            "192.0.2.1",
        )

    def test_invalid_ipv4_gateway(self):
        for gateway in ("192.0.3.1", "192.0.2.0", "192.0.2.255"):
            with self.subTest(gateway=gateway), self.assertRaises(ValueError):
                validate_gateway(gateway, "192.0.2.10/24")

    def test_valid_ipv6_gateway_and_link_local(self):
        self.assertEqual(
            str(validate_gateway("2001:db8:1::1", "2001:db8:1::10/64")),
            "2001:db8:1::1",
        )
        self.assertEqual(
            str(validate_gateway("fe80::1", "2001:db8:1::10/64")),
            "fe80::1",
        )

    def test_invalid_ipv6_gateway(self):
        with self.assertRaises(ValueError):
            validate_gateway("2001:db9::1", "2001:db8:1::10/64")
        with self.assertRaises(ValueError):
            validate_gateway("192.0.2.1", "2001:db8:1::10/64")


if __name__ == "__main__":
    unittest.main()
