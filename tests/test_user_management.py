import unittest
from unittest.mock import patch, Mock
from types import SimpleNamespace

from lib.user_management import (
    UserManagementError, _account, assign_role, list_users,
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

    def test_assigns_role_without_touching_unrelated_groups(self):
        original = {"router-control-admin", "audio", "video"}
        account = SimpleNamespace(pw_uid=1001, pw_name="alice", pw_gid=1001)
        runner = Mock(return_value=SimpleNamespace(returncode=0, stderr="", stdout=""))
        with patch("lib.user_management.os.getuid", return_value=0), patch(
            "lib.user_management.pwd.getpwnam", return_value=account
        ), patch("lib.user_management._ensure_groups"), patch(
            "lib.user_management._member_groups", return_value=original
        ):
            result = assign_role("alice", "monitor", confirm=True, runner=runner)
        self.assertEqual(result, {"username": "alice", "role": "monitor"})
        commands = [c.args[0] for c in runner.call_args_list]
        self.assertIn(["gpasswd", "-d", "alice", "router-control-admin"], commands)
        self.assertIn(["usermod", "-a", "-G", "router-control-monitor", "alice"], commands)
        self.assertIn(["usermod", "-a", "-G", "router-control-broker", "alice"], commands)
        self.assertFalse(any("audio" in command or "video" in command for command in commands))
        self.assertEqual(len(commands), 3)

    def test_assigns_none_by_removing_only_managed_role(self):
        account = SimpleNamespace(pw_uid=1001, pw_name="alice", pw_gid=1001)
        runner = Mock(return_value=SimpleNamespace(returncode=0, stderr="", stdout=""))
        with patch("lib.user_management.os.getuid", return_value=0), patch(
            "lib.user_management.pwd.getpwnam", return_value=account
        ), patch("lib.user_management._ensure_groups"), patch(
            "lib.user_management._member_groups", return_value={"router-control-operator", "audio"}
        ):
            assign_role("alice", "none", confirm=True, runner=runner)
        self.assertEqual([c.args[0] for c in runner.call_args_list], [
            ["gpasswd", "-d", "alice", "router-control-operator"]
        ])

    def test_failed_assignment_restores_only_missing_original_role(self):
        account = SimpleNamespace(pw_uid=1001, pw_name="alice", pw_gid=1001)
        original = {"router-control-admin", "audio"}
        runner = Mock(side_effect=[
            SimpleNamespace(returncode=0, stderr="", stdout=""),
            SimpleNamespace(returncode=1, stderr="simulated failure", stdout=""),
            SimpleNamespace(returncode=0, stderr="", stdout=""),
        ])
        with patch("lib.user_management.os.getuid", return_value=0), patch(
            "lib.user_management.pwd.getpwnam", return_value=account
        ), patch("lib.user_management._ensure_groups"), patch(
            "lib.user_management._member_groups", side_effect=[original, {"audio"}]
        ):
            with self.assertRaisesRegex(UserManagementError, "původní role byla obnovena"):
                assign_role("alice", "monitor", confirm=True, runner=runner)
        commands = [c.args[0] for c in runner.call_args_list]
        self.assertEqual(commands, [
            ["gpasswd", "-d", "alice", "router-control-admin"],
            ["usermod", "-a", "-G", "router-control-monitor", "alice"],
            ["usermod", "-a", "-G", "router-control-admin", "alice"],
        ])

    def test_list_users_skips_non_interactive_service_accounts(self):
        accounts = [
            SimpleNamespace(pw_uid=1001, pw_name="alice", pw_gid=1001, pw_shell="/bin/bash"),
            SimpleNamespace(pw_uid=1002, pw_name="service", pw_gid=1002, pw_shell="/usr/sbin/nologin"),
        ]
        with patch("lib.user_management.pwd.getpwall", return_value=accounts), patch(
            "lib.user_management._member_groups", return_value=set()
        ):
            self.assertEqual(list_users(), [{"username": "alice", "role": "none"}])

    def test_rejects_unknown_role(self):
        with patch("lib.user_management.os.getuid", return_value=0), patch(
            "lib.user_management.pwd.getpwnam",
            return_value=SimpleNamespace(pw_uid=1001, pw_name="alice", pw_gid=1001),
        ):
            with self.assertRaisesRegex(UserManagementError, "Neznámá"):
                assign_role("alice", "superuser", confirm=True)


if __name__ == "__main__":
    unittest.main()
