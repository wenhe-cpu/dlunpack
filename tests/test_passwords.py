from __future__ import annotations

import stat
import tempfile
import unittest
from pathlib import Path

from dlunpack.passwords import (
    FilePasswordStore,
    PasswordStoreError,
    PasswordVault,
    load_sidecar_passwords,
)


class PasswordStoreTests(unittest.TestCase):
    def test_store_round_trip_and_permissions(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dlunpack-pw-") as temporary:
            store_path = Path(temporary) / "nested" / "passwords.json"
            store = FilePasswordStore(store_path)

            self.assertEqual(store.load(), [])
            self.assertTrue(store.remember("first"))
            self.assertFalse(store.remember("first"))
            self.assertTrue(store.remember("second"))

            self.assertEqual(store.load(), ["second", "first"])
            self.assertEqual(stat.S_IMODE(store_path.stat().st_mode), 0o600)

    def test_corrupt_store_is_reported_not_silently_overwritten(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dlunpack-pw-") as temporary:
            store_path = Path(temporary) / "passwords.json"
            store_path.write_text("this is not json", encoding="utf-8")
            with self.assertRaises(PasswordStoreError):
                FilePasswordStore(store_path).load()
            self.assertEqual(store_path.read_text(encoding="utf-8"), "this is not json")

    def test_vault_notifies_only_for_newly_successful_passwords(self) -> None:
        remembered: list[str] = []
        vault = PasswordVault(["first"], on_success=remembered.append)
        vault.remember_success("second")
        vault.remember_success("second")
        vault.remember_success(None)

        self.assertEqual(remembered, ["second"])
        self.assertEqual(vault.successful, ("second",))

    def test_clear_removes_store_file(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dlunpack-pw-") as temporary:
            store_path = Path(temporary) / "passwords.json"
            store = FilePasswordStore(store_path)
            store.remember("secret")
            self.assertTrue(store_path.exists())
            store.clear()
            self.assertFalse(store_path.exists())
            self.assertEqual(store.load(), [])

    def test_add_and_replace_preserve_order_and_deduplicate(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dlunpack-pw-") as temporary:
            store_path = Path(temporary) / "passwords.json"
            store = FilePasswordStore(store_path)
            self.assertTrue(store.add("first"))
            self.assertTrue(store.add("last", front=False))
            self.assertEqual(store.load(), ["first", "last"])
            self.assertFalse(store.add("first"))

            store.replace(["last", "first", "last", ""])
            self.assertEqual(store.load(), ["last", "first"])
            self.assertEqual(stat.S_IMODE(store_path.stat().st_mode), 0o600)

    def test_sidecar_password_hints_are_read_from_filenames(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dlunpack-pw-") as temporary:
            directory = Path(temporary)
            (directory / "解压密码  first").touch()
            (directory / "解压密码: second").touch()
            (directory / "解压密码：third").touch()
            (directory / "解压密码.txt").write_text("not in filename\n")
            (directory / "解压密码  a-directory").mkdir()
            (directory / "readme.txt").write_text("unrelated\n")

            self.assertEqual(
                load_sidecar_passwords(directory),
                ["first", "second", "third"],
            )
            self.assertEqual(load_sidecar_passwords(directory / "missing"), [])


if __name__ == "__main__":
    unittest.main()
