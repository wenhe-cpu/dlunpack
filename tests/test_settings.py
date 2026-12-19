from __future__ import annotations

import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from dlunpack.settings import LastFolderStore, default_settings_path


class LastFolderStoreTests(unittest.TestCase):
    def test_round_trip_and_permissions(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dlunpack-settings-") as temporary:
            base = Path(temporary)
            folder = base / "downloads"
            folder.mkdir()
            settings_path = base / "settings.json"
            store = LastFolderStore(settings_path)
            self.assertIsNone(store.last_folder)

            store.remember(folder)

            self.assertEqual(store.last_folder, folder)
            self.assertTrue(settings_path.is_file())
            self.assertEqual(
                LastFolderStore(settings_path).last_folder,
                folder,
            )
            self.assertEqual(stat.S_IMODE(settings_path.stat().st_mode), 0o600)

    def test_corrupt_or_missing_folder_is_ignored(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dlunpack-settings-") as temporary:
            base = Path(temporary)
            settings_path = base / "settings.json"
            settings_path.write_text("not json", encoding="utf-8")
            self.assertIsNone(LastFolderStore(settings_path).last_folder)

            missing = base / "gone"
            settings_path.write_text(
                json.dumps({"last_folder": str(missing)}),
                encoding="utf-8",
            )
            self.assertIsNone(LastFolderStore(settings_path).last_folder)

    def test_environment_override(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dlunpack-settings-") as temporary:
            settings_path = Path(temporary) / "custom.json"
            with patch.dict(
                os.environ,
                {"DLUNPACK_SETTINGS_PATH": str(settings_path)},
            ):
                self.assertEqual(default_settings_path(), settings_path)


if __name__ == "__main__":
    unittest.main()
