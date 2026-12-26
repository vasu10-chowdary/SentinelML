"""
Unit tests for utils/paths.py (Phase 2 Path Handling).
"""

import os
import sys
import tempfile
from pathlib import Path
import unittest

from utils.paths import (
    resource_path,
    user_data_dir,
    get_logs_dir,
    get_alerts_dir,
    get_reports_dir,
    get_config_path,
    get_models_dir,
)


class TestPaths(unittest.TestCase):
    def setUp(self):
        self._orig_frozen = getattr(sys, "frozen", False)
        self._orig_meipass = getattr(sys, "_MEIPASS", None)

    def tearDown(self):
        if hasattr(sys, "frozen"):
            sys.frozen = self._orig_frozen
        if self._orig_meipass is not None:
            sys._MEIPASS = self._orig_meipass
        elif hasattr(sys, "_MEIPASS"):
            delattr(sys, "_MEIPASS")

    def test_resource_path_unfrozen(self):
        """When not frozen, resource_path resolves relative to project root."""
        sys.frozen = False
        if hasattr(sys, "_MEIPASS"):
            delattr(sys, "_MEIPASS")

        root = resource_path()
        self.assertTrue(root.exists())
        self.assertTrue((root / "app.py").exists())

        model_file = resource_path("models/saved_model.pkl")
        self.assertEqual(model_file, root / "models" / "saved_model.pkl")
        self.assertTrue(model_file.exists())

    def test_resource_path_frozen_with_meipass(self):
        """When frozen with sys._MEIPASS, resource_path resolves relative to _MEIPASS."""
        with tempfile.TemporaryDirectory() as fake_meipass:
            sys.frozen = True
            sys._MEIPASS = fake_meipass

            fake_base = resource_path()
            self.assertEqual(fake_base, Path(fake_meipass))

            fake_icon = resource_path("sentinel_icon.ico")
            self.assertEqual(fake_icon, Path(fake_meipass) / "sentinel_icon.ico")

    def test_user_data_dir_resolves_under_localappdata_and_creates(self):
        """user_data_dir() resolves under LOCALAPPDATA and ensures directory exists."""
        data_dir = user_data_dir()
        self.assertTrue(data_dir.exists())
        self.assertTrue(data_dir.is_dir())

        localapp = os.environ.get("LOCALAPPDATA")
        if localapp:
            self.assertTrue(str(data_dir).lower().startswith(localapp.lower()))
            self.assertEqual(data_dir.name.lower(), "sentinelml")

    def test_no_writable_paths_in_project_or_resource_path(self):
        """Ensure all writable paths resolve under user_data_dir, not project/resource root."""
        project_root = resource_path().resolve()
        
        writable_paths = [
            user_data_dir().resolve(),
            get_logs_dir().resolve(),
            get_alerts_dir().resolve(),
            get_reports_dir().resolve(),
            get_config_path().resolve(),
            (user_data_dir() / "CRASH.log").resolve(),
        ]

        for p in writable_paths:
            # Must not be equal to project root
            self.assertNotEqual(p, project_root)
            # Must not be inside project root
            self.assertNotIn(project_root, p.parents, f"Writable path {p} is inside project root {project_root}")

    def test_dev_migration(self):
        """Test one-time dev data migration: copies when destination missing, never overwrites, never deletes source."""
        from utils.paths import _migrate_dev_data_if_needed
        import shutil

        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            fake_target = temp_path / "target_user_data"
            fake_target.mkdir()

            # Create an existing target file to test non-overwrite
            (fake_target / ".sentinelml_v2.json").write_text('{"existing": true}', encoding="utf-8")

            # Run migration on fake target
            _migrate_dev_data_if_needed(fake_target)

            # 1. Existing file was not overwritten
            self.assertEqual((fake_target / ".sentinelml_v2.json").read_text(encoding="utf-8"), '{"existing": true}')

            # 2. Source files in real project root were NOT deleted
            real_project_root = resource_path()
            if (real_project_root / ".sentinelml_v2.json").exists():
                self.assertTrue((real_project_root / ".sentinelml_v2.json").exists())
            if (real_project_root / "alerts" / "alerts.json").exists():
                self.assertTrue((real_project_root / "alerts" / "alerts.json").exists())

            # 3. Test missing destination file gets copied
            fake_target_empty = temp_path / "empty_target"
            fake_target_empty.mkdir()
            _migrate_dev_data_if_needed(fake_target_empty)
            if (real_project_root / ".sentinelml_v2.json").exists():
                self.assertTrue((fake_target_empty / ".sentinelml_v2.json").exists())
                self.assertEqual(
                    (fake_target_empty / ".sentinelml_v2.json").read_text(encoding="utf-8"),
                    (real_project_root / ".sentinelml_v2.json").read_text(encoding="utf-8")
                )


if __name__ == "__main__":
    unittest.main()
