import unittest
from unittest.mock import patch, call
from types import SimpleNamespace

from lib.user_management import (
    ROLE_GROUPS, UserManagementError, _account, assign_role,
)


class UserManagementTests(unittest.TestCase):
    def test_refuses_non_root(self):
        with self.assertRaisesRegex(UserManagementError, "root"):
            assign_role("alice", "monitor", confirm=True, uid=1000)

    def test_requires_explicit_confirmation(self):
        with patch("lib.user_management.os.getuid", return_value=0), patch(
            "lib.user_management.pwd.getpwnam",
            return_value=SimpleNamespace(pw_uid=1001, pw_name="alice", pw_gid=1001),
        ):
            with self.assertRaisesRegex(UserManagementError, "potvrzení"):
                assign_role("alice", "monitor", confirm=False)

    def test_root_account_cannot_be_modified(self):
        with patch("lib.user_management.pwd.getpwnam",
                   return_value=SimpleNamespace(pw_uid=0, pw_name="root")):
            with self.assertRaisesRegex(UserManagementError, "root"):
                _account("root")

    def test_rejects_invalid_username_before_lookup(self):
        with self.assertRaisesRegex(UserManagementError, "formát"):
            _account("../alice")

    def test_rejects_unknown_role(self):
        with patch("lib.user_management.os.getuid", return_value=0), patch(
            "lib.user_management.pwd.getpwnam",
            return_value=SimpleNamespace(pw_uid=1001, pw_name="alice", pw_gid=1001),
        ):
            with self.assertRaisesRegex(UserManagementError, "Neznámou"):
                assign_role("alice", "superuser", confirm=True)


if __name__ == "__main__":
    unittest.main()
