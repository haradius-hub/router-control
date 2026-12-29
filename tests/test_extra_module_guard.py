import hashlib
import os
import stat
import tempfile
import unittest
from pathlib import Path

from lib.extra_module_guard import ModuleTrustError, verify_extra_module


class ExtraModuleGuardTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "router-control"
        self.extra = self.root / "modules" / "extra"
        self.extra.mkdir(parents=True)
        self.module = self.extra / "example.sh"
        self.module.write_text("#!/usr/bin/env bash\n")
        self.config = self.root / "config"
        self.config.mkdir()
        self.manifest = self.config / "extra-modules.sha256"
        os.chmod(self.root, 0o700)
        os.chmod(self.root / "modules", 0o700)
        os.chmod(self.extra, 0o700)
        os.chmod(self.module, 0o600)
        self.uid = os.getuid()
        for path in (self.root, self.root / "modules", self.extra, self.module, self.config):
            os.chown(path, self.uid, os.getgid())

    def tearDown(self):
        self.temp.cleanup()


    def write_manifest(self, content=None):
        if content is None:
            rows = []
            for module in sorted(self.extra.glob("*.sh")):
                digest = hashlib.sha256(module.read_bytes()).hexdigest()
                rows.append(f"{digest}  {module.name}")
            content = "\n".join(rows) + "\n"
        self.manifest.write_text(content, encoding="ascii")
        os.chmod(self.manifest, 0o600)
        os.chown(self.manifest, self.uid, os.getgid())

    def test_accepts_module_matching_protected_manifest(self):
        self.write_manifest()
        verify_extra_module(self.root, self.module, self.uid, self.manifest)

    def test_rejects_modified_module(self):
        self.write_manifest()
        self.module.write_text("# modified after manifest\n")
        with self.assertRaises(ModuleTrustError):
            verify_extra_module(self.root, self.module, self.uid, self.manifest)

    def test_rejects_missing_manifest_entry(self):
        self.write_manifest("")
        with self.assertRaises(ModuleTrustError):
            verify_extra_module(self.root, self.module, self.uid, self.manifest)

    def test_rejects_duplicate_manifest_entry(self):
        import hashlib
        digest = hashlib.sha256(self.module.read_bytes()).hexdigest()
        row = f"{digest}  example.sh\n"
        self.write_manifest(row + row)
        with self.assertRaises(ModuleTrustError):
            verify_extra_module(self.root, self.module, self.uid, self.manifest)

    def test_rejects_group_writable_manifest(self):
        self.write_manifest()
        os.chmod(self.manifest, 0o620)
        with self.assertRaises(ModuleTrustError):
            verify_extra_module(self.root, self.module, self.uid, self.manifest)

    def test_rejects_unlisted_extra_module(self):
        self.write_manifest()
        extra = self.extra / "unlisted.sh"
        extra.write_text("# not in manifest\n")
        os.chmod(extra, 0o600)
        os.chown(extra, self.uid, os.getgid())
        with self.assertRaises(ModuleTrustError):
            verify_extra_module(self.root, self.module, self.uid, self.manifest)

    def test_accepts_root_owned_private_regular_module(self):
        verify_extra_module(self.root, self.module, self.uid)

    def test_rejects_symlink_module(self):
        target = self.extra / "target.sh"
        target.write_text("# harmless\n")
        self.module.unlink()
        self.module.symlink_to(target)
        with self.assertRaises(ModuleTrustError):
            verify_extra_module(self.root, self.module, self.uid)

    def test_rejects_non_regular_file(self):
        self.module.unlink()
        os.mkfifo(self.module)
        with self.assertRaises(ModuleTrustError):
            verify_extra_module(self.root, self.module, self.uid)

    def test_rejects_group_writable_file(self):
        os.chmod(self.module, 0o620)
        with self.assertRaises(ModuleTrustError):
            verify_extra_module(self.root, self.module, self.uid)

    def test_rejects_world_writable_file(self):
        os.chmod(self.module, 0o606)
        with self.assertRaises(ModuleTrustError):
            verify_extra_module(self.root, self.module, self.uid)

    def test_rejects_group_writable_parent(self):
        os.chmod(self.extra, 0o770)
        with self.assertRaises(ModuleTrustError):
            verify_extra_module(self.root, self.module, self.uid)

    def test_rejects_world_writable_install_root(self):
        os.chmod(self.root, 0o707)
        with self.assertRaises(ModuleTrustError):
            verify_extra_module(self.root, self.module, self.uid)

    def test_rejects_group_writable_ancestor_of_install_root(self):
        os.chmod(self.temp.name, 0o770)
        with self.assertRaises(ModuleTrustError):
            verify_extra_module(self.root, self.module, self.uid)

    def test_rejects_world_writable_ancestor_of_install_root(self):
        os.chmod(self.temp.name, 0o707)
        with self.assertRaises(ModuleTrustError):
            verify_extra_module(self.root, self.module, self.uid)

    def test_rejects_relative_paths(self):
        with self.assertRaises(ModuleTrustError):
            verify_extra_module(Path("relative-root"), Path("relative-root/modules/extra/example.sh"), self.uid)

    def test_rejects_wrong_owner(self):
        with self.assertRaises(ModuleTrustError):
            verify_extra_module(self.root, self.module, self.uid + 1)

    def test_rejects_hardlink(self):
        alias = self.extra / "alias"
        os.link(self.module, alias)
        with self.assertRaises(ModuleTrustError):
            verify_extra_module(self.root, self.module, self.uid)

    def test_rejects_module_outside_extra_directory(self):
        outside = self.root / "modules" / "other.sh"
        outside.write_text("#!/bin/bash\n")
        with self.assertRaises(ModuleTrustError):
            verify_extra_module(self.root, outside, self.uid)

    def test_rejects_parent_symlink(self):
        real_extra = self.root / "real-extra"
        real_extra.mkdir()
        (real_extra / "sample.sh").write_text("#!/bin/bash\n")
        (self.root / "modules" / "extra-link").symlink_to(real_extra)
        linked_module = self.root / "modules" / "extra-link" / "sample.sh"
        with self.assertRaises(ModuleTrustError):
            verify_extra_module(self.root, linked_module, self.uid)

    def test_rejects_dotdot_path(self):
        with self.assertRaises(ModuleTrustError):
            verify_extra_module(self.root, self.extra / ".." / "extra" / "example.sh", self.uid)


if __name__ == "__main__":
    unittest.main()
