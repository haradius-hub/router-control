import unittest

from lib.access_control import (
    ADMIN_GROUP, MONITOR_GROUP, OPERATOR_GROUP,
    capabilities_for_role, resolve_role,
)


class AccessControlTests(unittest.TestCase):
    def test_root_is_always_admin(self):
        self.assertEqual(resolve_role("root", [], uid=0), "admin")

    def test_admin_group_has_precedence(self):
        self.assertEqual(resolve_role("alice", [MONITOR_GROUP, ADMIN_GROUP]), "admin")

    def test_operator_group_has_precedence_over_monitor(self):
        self.assertEqual(resolve_role("bob", [MONITOR_GROUP, OPERATOR_GROUP]), "operator")

    def test_monitor_group_grants_read_only_role(self):
        self.assertEqual(resolve_role("carol", [MONITOR_GROUP]), "monitor")
        caps = capabilities_for_role("monitor")
        self.assertIn("read_metrics", caps)
        self.assertNotIn("manage_network", caps)
        self.assertNotIn("restore_backup", caps)

    def test_unassigned_user_gets_no_access(self):
        self.assertEqual(resolve_role("dave", [], uid=1000), "none")
        self.assertEqual(capabilities_for_role("none"), ())

    def test_unknown_role_fails_closed(self):
        self.assertEqual(capabilities_for_role("superuser"), ())


if __name__ == "__main__":
    unittest.main()
