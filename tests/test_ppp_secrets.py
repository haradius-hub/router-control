import os
import stat
import tempfile
import unittest
from unittest.mock import patch

import lib.ppp_secrets as ppp_secrets
from pathlib import Path

from lib.ppp_secrets import (
    BEGIN_MARKER,
    CHAP_FILE_NAME,
    END_MARKER,
    PAP_FILE_NAME,
    SECRET_DIR_NAME,
    SECRET_FILE_NAME,
    CredentialsError,
    _pppd_quote,
    load_saved_username,
    store_credentials,
)


class PPPSecretsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.ppp_dir = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def store(self, username="user@example.invalid", password="P@ss word!"):
        store_credentials(username, password, ppp_dir=self.ppp_dir, require_root=False)

    def test_password_is_stored_separately_and_not_in_auth_files(self):
        password = 'P@ss "quoted" \\ value'
        self.store(password=password)
        secret_path = self.ppp_dir / SECRET_DIR_NAME / SECRET_FILE_NAME
        self.assertEqual(secret_path.read_text(encoding="utf-8"), _pppd_quote(password) + "\n")
        for filename in (PAP_FILE_NAME, CHAP_FILE_NAME):
            content = (self.ppp_dir / filename).read_text(encoding="utf-8")
            self.assertIn('"user@example.invalid" * "', content)
            self.assertIn("@" + str(secret_path), content)
            self.assertNotIn(password, content)

    def test_quotes_special_characters_in_username_and_password(self):
        username = 'user#tag"slash\\name'
        password = '@literal with "quotes" and \\ slashes'
        self.store(username=username, password=password)
        secret_path = self.ppp_dir / SECRET_DIR_NAME / SECRET_FILE_NAME
        self.assertEqual(secret_path.read_text(encoding="utf-8"), _pppd_quote(password) + "\n")
        pap = (self.ppp_dir / PAP_FILE_NAME).read_text(encoding="utf-8")
        self.assertIn(_pppd_quote(username), pap)
        self.assertIn("@" + str(secret_path), pap)
        self.assertNotIn(password, pap)

    def test_preserves_existing_entries_and_manages_only_its_block(self):
        (self.ppp_dir / PAP_FILE_NAME).write_text(
            '# Existing provider entry\n"other-user" * "other-secret"\n', encoding="utf-8"
        )
        self.store()
        content = (self.ppp_dir / PAP_FILE_NAME).read_text(encoding="utf-8")
        self.assertIn('"other-user" * "other-secret"', content)
        self.assertEqual(content.count(BEGIN_MARKER), 1)
        self.assertEqual(content.count(END_MARKER), 1)

    def test_store_rolls_back_all_files_when_chap_update_fails(self):
        self.store(username="old-user", password="old-password")
        pap_path = self.ppp_dir / PAP_FILE_NAME
        chap_path = self.ppp_dir / CHAP_FILE_NAME
        secret_path = self.ppp_dir / SECRET_DIR_NAME / SECRET_FILE_NAME
        before = (pap_path.read_bytes(), chap_path.read_bytes(), secret_path.read_bytes())
        real_write = ppp_secrets._atomic_write_at
        failed_once = False

        def fail_first_chap_write(dir_fd, name, data, *, require_root):
            nonlocal failed_once
            if name == CHAP_FILE_NAME and not failed_once:
                failed_once = True
                raise CredentialsError("simulated write failure")
            return real_write(dir_fd, name, data, require_root=require_root)

        with patch("lib.ppp_secrets._atomic_write_at", side_effect=fail_first_chap_write):
            with self.assertRaisesRegex(CredentialsError, "původní konfigurace byla obnovena"):
                store_credentials(
                    "new-user", "new-password",
                    ppp_dir=self.ppp_dir, require_root=False,
                )

        after = (pap_path.read_bytes(), chap_path.read_bytes(), secret_path.read_bytes())
        self.assertEqual(after, before)
        self.assertEqual(load_saved_username(ppp_dir=self.ppp_dir, require_root=False), "old-user")

    def test_repeated_store_replaces_managed_block_without_duplicates(self):
        self.store(password="first-secret")
        self.store(password="second-secret")
        for filename in (PAP_FILE_NAME, CHAP_FILE_NAME):
            content = (self.ppp_dir / filename).read_text(encoding="utf-8")
            self.assertEqual(content.count(BEGIN_MARKER), 1)
            self.assertEqual(content.count(END_MARKER), 1)
        secret = (self.ppp_dir / SECRET_DIR_NAME / SECRET_FILE_NAME).read_text(encoding="utf-8")
        self.assertEqual(secret, '"second-secret"\n')
        self.assertNotIn("first-secret", secret)

    def test_load_saved_username_verifies_pap_chap_and_secret(self):
        self.store(username="stored-user", password="stored-password")
        self.assertEqual(load_saved_username(ppp_dir=self.ppp_dir, require_root=False), "stored-user")

    def test_load_saved_username_rejects_insecure_auth_file(self):
        self.store(username="stored-user", password="stored-password")
        os.chmod(self.ppp_dir / PAP_FILE_NAME, 0o644)
        with self.assertRaises(CredentialsError):
            load_saved_username(ppp_dir=self.ppp_dir, require_root=False)

    def test_load_saved_username_rejects_missing_secret_file(self):
        self.store(username="stored-user", password="stored-password")
        (self.ppp_dir / SECRET_DIR_NAME / SECRET_FILE_NAME).unlink()
        with self.assertRaises(CredentialsError):
            load_saved_username(ppp_dir=self.ppp_dir, require_root=False)

    def test_permissions_are_restricted(self):
        self.store()
        secret_dir = self.ppp_dir / SECRET_DIR_NAME
        self.assertEqual(stat.S_IMODE(secret_dir.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((secret_dir / SECRET_FILE_NAME).stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE((self.ppp_dir / PAP_FILE_NAME).stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE((self.ppp_dir / CHAP_FILE_NAME).stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE((self.ppp_dir / ".router-control-ppp-secrets.lock").stat().st_mode), 0o600)

    def test_rejects_control_characters_and_whitespace_in_username(self):
        for username in ("", "user name", "user\nname", "user\x00name"):
            with self.subTest(username=repr(username)):
                with self.assertRaises(CredentialsError):
                    self.store(username=username)

    def test_rejects_empty_or_multiline_password(self):
        for password in ("", "line1\nline2", "line1\rline2", "bad\x00secret"):
            with self.subTest(password=repr(password)):
                with self.assertRaises(CredentialsError):
                    self.store(password=password)

    def test_rejects_symlink_auth_file(self):
        target = self.ppp_dir / "outside"
        target.write_text("do not modify\n", encoding="utf-8")
        (self.ppp_dir / PAP_FILE_NAME).symlink_to(target)
        with self.assertRaises(CredentialsError):
            self.store()
        self.assertEqual(target.read_text(encoding="utf-8"), "do not modify\n")

    def test_rejects_symlink_secret_directory(self):
        outside = self.ppp_dir / "outside"
        outside.mkdir()
        (self.ppp_dir / SECRET_DIR_NAME).symlink_to(outside, target_is_directory=True)
        with self.assertRaises(CredentialsError):
            self.store()
        self.assertFalse((outside / SECRET_FILE_NAME).exists())

    def test_rejects_existing_unmanaged_username_without_overwriting(self):
        original = '"user@example.invalid" * "manually-managed-secret"\n'
        (self.ppp_dir / PAP_FILE_NAME).write_text(original, encoding="utf-8")
        with self.assertRaises(CredentialsError):
            self.store()
        self.assertEqual((self.ppp_dir / PAP_FILE_NAME).read_text(encoding="utf-8"), original)

    def test_rejects_line_continuation_without_overwriting(self):
        original = '"other-user" * "other-secret" \\\ncontinued\n'
        (self.ppp_dir / PAP_FILE_NAME).write_text(original, encoding="utf-8")
        with self.assertRaises(CredentialsError):
            self.store()
        self.assertEqual((self.ppp_dir / PAP_FILE_NAME).read_text(encoding="utf-8"), original)

    def test_rejects_malformed_managed_block_without_overwriting(self):
        original = f"{BEGIN_MARKER}\npartial block\n"
        (self.ppp_dir / PAP_FILE_NAME).write_text(original, encoding="utf-8")
        with self.assertRaises(CredentialsError):
            self.store()
        self.assertEqual((self.ppp_dir / PAP_FILE_NAME).read_text(encoding="utf-8"), original)

    def test_pppd_word_escaping(self):
        self.assertEqual(_pppd_quote('a"b\\c'), '"a\\"b\\\\c"')


if __name__ == "__main__":
    unittest.main()
