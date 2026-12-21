import unittest
from types import SimpleNamespace
from unittest.mock import patch

from lib.privileged_broker import ACTION_CAPABILITIES, authorize_action


class PrivilegedBrokerPolicyTests(unittest.TestCase):
    def setUp(self):
        self.account = SimpleNamespace(pw_name="alice", pw_gid=1001)

    def _identity(self, groups, uid=1001):
        return (
            patch("lib.privileged_broker.pwd.getpwuid", return_value=self.account),
            patch("lib.privileged_broker.os.getgrouplist", return_value=[1001, *range(2000, 2000 + len(groups))]),
            patch("lib.privileged_broker.grp.getgrgid",
                  side_effect=[SimpleNamespace(gr_name=name) for name in groups]),
        )

    def test_monitor_can_read_status_but_not_create_backup(self):
        p1, p2, p3 = self._identity(["router-control-monitor"])
        with p1, p2, p3:
            self.assertTrue(authorize_action("status", uid=1001)["authorized"])
        p1, p2, p3 = self._identity(["router-control-monitor"])
        with p1, p2, p3:
            result = authorize_action("create_backup", uid=1001)
        self.assertFalse(result["authorized"])
        self.assertEqual(result["reason"], "capability_denied")

    def test_operator_can_create_but_not_restore_backup(self):
        p1, p2, p3 = self._identity(["router-control-operator"])
        with p1, p2, p3:
            self.assertTrue(authorize_action("create_backup", uid=1001)["authorized"])
        p1, p2, p3 = self._identity(["router-control-operator"])
        with p1, p2, p3:
            self.assertFalse(authorize_action("restore_backup", uid=1001)["authorized"])

    def test_admin_can_manage_vpn(self):
        p1, p2, p3 = self._identity(["router-control-admin"])
        with p1, p2, p3:
            self.assertTrue(authorize_action("manage_vpn", uid=1001)["authorized"])

    def test_root_is_admin(self):
        with patch("lib.privileged_broker.pwd.getpwuid", return_value=self.account), patch(
            "lib.privileged_broker.os.getgrouplist", return_value=[1001]
        ), patch("lib.privileged_broker.grp.getgrgid", side_effect=KeyError):
            self.assertTrue(authorize_action("restore_backup", uid=0)["authorized"])

    def test_unknown_action_fails_closed_without_identity_lookup(self):
        with patch("lib.privileged_broker.pwd.getpwuid") as lookup:
            result = authorize_action("run_shell", uid=1001)
        self.assertFalse(result["authorized"])
        self.assertEqual(result["reason"], "unknown_action")
        lookup.assert_not_called()

    def test_missing_identity_fails_closed(self):
        with patch("lib.privileged_broker.pwd.getpwuid", side_effect=KeyError):
            result = authorize_action("status", uid=99999)
        self.assertFalse(result["authorized"])
        self.assertEqual(result["reason"], "identity_unavailable")

    def test_action_map_is_explicit_and_non_empty(self):
        self.assertEqual(len(ACTION_CAPABILITIES), 11)
        self.assertNotIn("shell", ACTION_CAPABILITIES)


if __name__ == "__main__":
    unittest.main()
