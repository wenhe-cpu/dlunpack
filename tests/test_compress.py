from __future__ import annotations

import tempfile
import unittest
import zipfile
from pathlib import Path

from dlunpack.compress import CompressionError, zip_folder


class CompressionTests(unittest.TestCase):
    def test_zip_folder_contains_the_folder_without_encryption(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dlunpack-zip-") as temporary:
            base = Path(temporary)
            folder = base / "游戏 文件夹"
            (folder / "nested").mkdir(parents=True)
            (folder / "a.txt").write_text("hello", encoding="utf-8")
            (folder / "nested" / "b.bin").write_bytes(b"payload")

            output = zip_folder(folder)
            self.assertIsNotNone(output)
            self.assertEqual(output, (base / "游戏 文件夹.zip").resolve())
            with zipfile.ZipFile(output) as archive:
                names = archive.namelist()
                self.assertIn("游戏 文件夹/a.txt", names)
                self.assertIn("游戏 文件夹/nested/b.bin", names)
                self.assertEqual(archive.read("游戏 文件夹/a.txt"), b"hello")
                self.assertTrue(
                    all(info.flag_bits & 0x1 == 0 for info in archive.infolist())
                )

    def test_existing_zip_is_skipped_unless_overwrite_requested(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dlunpack-zip-") as temporary:
            base = Path(temporary)
            folder = base / "Game"
            folder.mkdir()
            (folder / "a.txt").write_text("old", encoding="utf-8")
            first = zip_folder(folder)
            self.assertIsNotNone(first)

            (folder / "a.txt").write_text("new", encoding="utf-8")
            self.assertIsNone(zip_folder(folder))
            with zipfile.ZipFile(first) as archive:
                self.assertEqual(archive.read("Game/a.txt"), b"old")

            second = zip_folder(folder, overwrite=True)
            self.assertEqual(second, first)
            with zipfile.ZipFile(second) as archive:
                self.assertEqual(archive.read("Game/a.txt"), b"new")

    def test_missing_folder_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dlunpack-zip-") as temporary:
            with self.assertRaises(CompressionError):
                zip_folder(Path(temporary) / "does-not-exist")


if __name__ == "__main__":
    unittest.main()
