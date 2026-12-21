import tempfile
import unittest
from pathlib import Path

from lib.extra_module_config import set_enabled, read_disabled


class ExtraModuleConfigTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.extra = self.root / "extra"
        self.extra.mkdir()
        for name in ("alpha", "beta", "gamma"):
            (self.extra / f"{name}.sh").write_text("#!/bin/bash\n")
        self.config = self.root / "router.conf"
        self.config.write_text('TITLE="Test"\nDISABLED_MODULES=("beta")\nKEEP="yes"\n')

    def tearDown(self):
        self.temp.cleanup()

    def test_enable_and_disable_preserves_other_config(self):
        disabled = set_enabled(self.config, self.extra, ["alpha", "gamma"])
        self.assertEqual(disabled, ["beta"])
        content = self.config.read_text()
        self.assertIn('TITLE="Test"', content)
        self.assertIn('KEEP="yes"', content)
        self.assertIn('DISABLED_MODULES=(beta)', content)

    def test_all_enabled_writes_empty_list(self):
        self.assertEqual(set_enabled(self.config, self.extra, ["alpha", "beta", "gamma"]), [])
        self.assertIn("DISABLED_MODULES=()", self.config.read_text())

    def test_unknown_module_is_rejected(self):
        with self.assertRaises(ValueError):
            set_enabled(self.config, self.extra, ["alpha", "missing"])

    def test_duplicate_module_is_rejected(self):
        with self.assertRaises(ValueError):
            set_enabled(self.config, self.extra, ["alpha", "alpha"])

    def test_symlink_config_is_rejected(self):
        target = self.root / "real.conf"
        target.write_text('DISABLED_MODULES=()\n')
        self.config.unlink()
        self.config.symlink_to(target)
        with self.assertRaises(ValueError):
            set_enabled(self.config, self.extra, ["alpha"])

    def test_ambiguous_config_is_rejected(self):
        self.config.write_text("DISABLED_MODULES=()\nDISABLED_MODULES=()\n")
        with self.assertRaises(ValueError):
            set_enabled(self.config, self.extra, ["alpha"])


if __name__ == "__main__":
    unittest.main()
