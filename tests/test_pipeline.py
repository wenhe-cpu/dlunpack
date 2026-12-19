from __future__ import annotations

import bz2
import io
import logging
import os
import shutil
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from dlunpack.passwords import FilePasswordStore, PasswordVault
from dlunpack.pipeline import Unpacker
from dlunpack.tools import (
    PROJECT_ROOT,
    ToolResult,
    find_7zz,
    find_lz4,
    find_rar,
    find_unrar,
    run_command,
)


logging.getLogger("dlunpack").setLevel(logging.CRITICAL)


def make_zip_bytes(entries: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in entries.items():
            archive.writestr(name, data)
    return buffer.getvalue()


class UnpackerTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory(prefix="dlunpack-test-")
        self.root = Path(self._temporary.name)
        self.build = self.root / "build"
        self.output = self.root / "output"
        self.build.mkdir()
        self.output.mkdir()

    def tearDown(self) -> None:
        self._temporary.cleanup()

    def run_unpacker(
        self,
        paths: list[Path],
        *,
        passwords: list[str] | None = None,
        prompt=None,
    ):
        unpacker = Unpacker(
            vault=PasswordVault(passwords or []),
            prompt=prompt,
            output_dir=self.output,
            max_depth=10,
        )
        return unpacker.run(paths)

    def assert_success(self, outcome) -> None:
        self.assertEqual(outcome.status, "success", outcome.error)

    def test_mp4_with_appended_zip_is_extracted(self) -> None:
        inner_zip = make_zip_bytes(
            {
                "Game/hello.txt": b"zip hidden behind a video prefix\n",
                "Game/readme.txt": b"read me\n",
            }
        )
        fake_mp4 = self.build / "fake.mp4"
        fake_mp4.write_bytes(b"FAKE-MP4-PREFIX" * 2000 + inner_zip)

        outcomes = self.run_unpacker([fake_mp4])

        self.assert_success(outcomes[0])
        self.assertTrue((self.output / "Game" / "hello.txt").is_file())
        self.assertTrue((self.output / "Game" / "readme.txt").is_file())
        self.assertEqual(
            (self.output / "Game" / "hello.txt").read_text(),
            "zip hidden behind a video prefix\n",
        )

    def test_mp4_with_encrypted_appended_zip_and_inner_7z_is_extracted(self) -> None:
        zip_binary = shutil.which("zip")
        if not zip_binary:
            self.skipTest("zip command is not available")
        workspace = self.build / "work"
        workspace.mkdir()
        payload = workspace / "Game"
        payload.mkdir()
        (payload / "hello.txt").write_text("encrypted zip hidden in video\n")
        inner = self.build / "payload.7z.001删除中文"
        result = run_command(
            [
                find_7zz(),
                "a",
                "-bb0",
                "-pSECRET",
                "-mhe=on",
                str(inner),
                "Game",
            ],
            cwd=workspace,
        )
        self.assertEqual(result.returncode, 0, result.output)

        encrypted_zip = self.build / "encrypted_inner.zip"
        result = run_command(
            [
                zip_binary,
                "-q",
                "-P",
                "SECRET",
                str(encrypted_zip),
                inner.name,
            ],
            cwd=self.build,
        )
        self.assertEqual(result.returncode, 0, result.output)

        fake_mp4 = self.build / "fake.mp4"
        fake_mp4.write_bytes(
            b"FAKE-MP4-PREFIX" * 2000 + encrypted_zip.read_bytes()
        )

        outcomes = self.run_unpacker([fake_mp4], passwords=["SECRET"])

        self.assert_success(outcomes[0])
        self.assertEqual(
            (self.output / "Game" / "hello.txt").read_text(),
            "encrypted zip hidden in video\n",
        )

    def test_bzip2_with_prefixed_aes_zip_uses_sidecar_password(self) -> None:
        workspace = self.build / "work"
        payload = workspace / "Sample" / "Game"
        payload.mkdir(parents=True)
        (payload / "hello.txt").write_text("encrypted zip inside bzip2\n")
        inner_zip = self.build / "inner.zip"
        result = run_command(
            [
                find_7zz(),
                "a",
                "-tzip",
                "-pSECRET",
                "-mem=AES256",
                str(inner_zip),
                "Sample",
            ],
            cwd=workspace,
        )
        self.assertEqual(result.returncode, 0, result.output)

        # The real sample has a data-descriptor prefix before the local header.
        archive = self.build / "Sample.MOV.bz2"
        archive.write_bytes(bz2.compress(b"PK\x07\x08" + inner_zip.read_bytes()))
        # Password text is encoded in an empty sibling filename.
        (self.build / "解压密码  SECRET").touch()

        outcomes = self.run_unpacker([archive])

        self.assert_success(outcomes[0])
        self.assertEqual(
            (self.output / "Sample" / "Game" / "hello.txt").read_text(),
            "encrypted zip inside bzip2\n",
        )

    def test_lz4_compressed_rar_is_extracted(self) -> None:
        workspace = self.build / "lz4_work"
        payload = workspace / "Game"
        payload.mkdir(parents=True)
        (payload / "hello.txt").write_text("lz4 rar payload\n")
        rar_path = self.build / "payload.rar"
        result = run_command(
            [find_rar(), "a", "-pSECRET", str(rar_path), "Game"],
            cwd=workspace,
        )
        self.assertEqual(result.returncode, 0, result.output)

        lz4_path = self.build / "payload.rar.lz4"
        result = run_command(
            [find_lz4(), "-f", str(rar_path), str(lz4_path)]
        )
        self.assertEqual(result.returncode, 0, result.output)

        outcomes = self.run_unpacker([lz4_path], passwords=["SECRET"])

        self.assert_success(outcomes[0])
        self.assertEqual(
            (self.output / "Game" / "hello.txt").read_text(),
            "lz4 rar payload\n",
        )

    def test_header_encrypted_7z_with_prompt(self) -> None:
        workspace = self.build / "work"
        workspace.mkdir()
        (workspace / "hello.txt").write_text("hidden\n")
        archive = self.build / "encrypted.7z"
        result = run_command(
            [find_7zz(), "a", "-pSECRET", "-mhe=on", str(archive), "hello.txt"],
            cwd=workspace,
        )
        self.assertEqual(result.returncode, 0, result.output)

        labels: list[str] = []

        def prompt(label: str) -> str:
            labels.append(label)
            return "SECRET"

        outcomes = self.run_unpacker([archive], prompt=prompt)

        self.assert_success(outcomes[0])
        self.assertEqual((self.output / "hello.txt").read_text(), "hidden\n")
        self.assertEqual(len(labels), 1)

    def test_nested_jpeg_with_appended_rar_is_extracted(self) -> None:
        workspace = self.build / "work"
        workspace.mkdir()
        payload = workspace / "Photo"
        payload.mkdir()
        (payload / "hello.txt").write_text("hidden behind a jpeg\n")
        inner_rar = self.build / "hidden.rar"
        result = run_command(
            [
                find_rar(),
                "a",
                "-idq",
                "-ma5",
                "-hpSECRET",
                str(inner_rar),
                "Photo",
            ],
            cwd=workspace,
        )
        self.assertEqual(result.returncode, 0, result.output)

        carrier = self.build / "PC00000.jpg"
        carrier.write_bytes(
            b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
            + b"\x00" * 128
            + inner_rar.read_bytes()
        )
        outer = self.build / "outer.7z"
        result = run_command(
            [
                find_7zz(),
                "a",
                "-pSECRET",
                "-mhe=on",
                str(outer),
                carrier.name,
            ],
            cwd=self.build,
        )
        self.assertEqual(result.returncode, 0, result.output)

        outcomes = self.run_unpacker([outer], passwords=["SECRET"])

        self.assert_success(outcomes[0])
        self.assertEqual(
            (self.output / "Photo" / "hello.txt").read_text(),
            "hidden behind a jpeg\n",
        )

    def test_missing_password_fails_cleanly(self) -> None:
        workspace = self.build / "work"
        workspace.mkdir()
        (workspace / "hello.txt").write_text("hidden\n")
        archive = self.build / "encrypted.7z"
        result = run_command(
            [find_7zz(), "a", "-pSECRET", "-mhe=on", str(archive), "hello.txt"],
            cwd=workspace,
        )
        self.assertEqual(result.returncode, 0, result.output)

        outcomes = self.run_unpacker([archive], passwords=[])

        self.assertEqual(outcomes[0].status, "failed")
        self.assertIn("Password", outcomes[0].error or "")
        self.assertFalse((self.output / "hello.txt").exists())

    def test_successful_prompt_is_remembered_and_reused(self) -> None:
        workspace = self.build / "work"
        workspace.mkdir()
        (workspace / "hello.txt").write_text("remembered password\n")
        archive = self.build / "remember.7z"
        result = run_command(
            [find_7zz(), "a", "-pSECRET", "-mhe=on", str(archive), "hello.txt"],
            cwd=workspace,
        )
        self.assertEqual(result.returncode, 0, result.output)
        store = FilePasswordStore(self.root / "passwords.json")

        wrong_then_right = iter(["WRONG", "SECRET"])
        prompt_labels: list[str] = []

        def first_prompt(label: str) -> str:
            prompt_labels.append(label)
            return next(wrong_then_right)

        first_vault = PasswordVault(store.load(), on_success=store.remember)
        first_unpacker = Unpacker(
            vault=first_vault,
            prompt=first_prompt,
            output_dir=self.output,
            max_depth=10,
        )
        first = first_unpacker.run([archive])

        self.assert_success(first[0])
        self.assertEqual(
            (self.output / "hello.txt").read_text(), "remembered password\n"
        )
        self.assertEqual(store.load(), ["SECRET"])
        self.assertEqual(len(prompt_labels), 2)

        second_output = self.root / "second-output"
        second_output.mkdir()
        second_vault = PasswordVault(store.load(), on_success=store.remember)

        def must_not_prompt(label: str) -> str:
            self.fail(f"stored password should have been tried; prompt={label}")

        second_unpacker = Unpacker(
            vault=second_vault,
            prompt=must_not_prompt,
            output_dir=second_output,
            max_depth=10,
        )
        second = second_unpacker.run([archive])

        self.assert_success(second[0])
        self.assertTrue((second_output / "hello.txt").is_file())

    def test_nested_encrypted_7z_wrapper_merges_same_name_folder(self) -> None:
        final = self.build / "final"
        game = final / "Game"
        game.mkdir(parents=True)
        (game / "hello.txt").write_text("nested payload\n")
        apk_bytes = make_zip_bytes({"AndroidManifest.xml": b"not-a-real-manifest"})
        (game / "app.apk").write_bytes(apk_bytes)

        inner = self.build / "inner.7z"
        result = run_command(
            [find_7zz(), "a", "-pSECRET", "-mhe=on", str(inner), "Game"],
            cwd=final,
        )
        self.assertEqual(result.returncode, 0, result.output)

        wrapper = self.build / "wrapper"
        (wrapper / "Game").mkdir(parents=True)
        shutil.copy2(inner, wrapper / "Game" / "Game.7z")
        outer = self.build / "outer.7z"
        result = run_command(
            [find_7zz(), "a", "-pSECRET", "-mhe=on", str(outer), "Game"],
            cwd=wrapper,
        )
        self.assertEqual(result.returncode, 0, result.output)

        outcomes = self.run_unpacker([outer], passwords=["WRONG", "SECRET"])

        self.assert_success(outcomes[0])
        self.assertEqual(
            (self.output / "Game" / "hello.txt").read_text(), "nested payload\n"
        )
        self.assertEqual((self.output / "app.apk").read_bytes(), apk_bytes)
        self.assertFalse((self.output / "Game" / "AndroidManifest.xml").exists())
        self.assertFalse((self.output / "Game" / "Game.7z").exists())
        self.assertEqual(len(outcomes[0].layers), 2)

    def test_internal_encrypted_archive_in_game_folder_is_not_opened(self) -> None:
        game_root = self.build / "game"
        game = game_root / "Game"
        tool = game / "Tool"
        tool.mkdir(parents=True)
        (game / "readme.txt").write_text("game readme\n")
        (game / "Game.exe").write_bytes(b"MZ" + b"\x00" * 256)
        (game / "data.bin").write_bytes(b"data")
        (game / "extra.dat").write_bytes(b"extra")

        secret_dir = self.build / "secret"
        secret_dir.mkdir()
        (secret_dir / "inner.txt").write_text("not for the user\n")
        internal = tool / "update_7z"
        created = tool / "update_7z.7z"
        result = run_command(
            [
                find_7zz(),
                "a",
                "-bb0",
                "-pSECRET",
                "-mhe=on",
                str(created),
                "inner.txt",
            ],
            cwd=secret_dir,
        )
        self.assertEqual(result.returncode, 0, result.output)
        self.assertTrue(created.is_file())
        created.rename(internal)

        outer = self.build / "download.zip"
        with zipfile.ZipFile(outer, "w", zipfile.ZIP_DEFLATED) as archive:
            for path in sorted(game_root.rglob("*")):
                if path.is_file():
                    archive.write(path, str(path.relative_to(game_root)))

        prompts: list[str] = []

        def prompt(label: str) -> str | None:
            prompts.append(label)
            return None

        outcomes = self.run_unpacker([outer], prompt=prompt)

        self.assert_success(outcomes[0])
        self.assertEqual(prompts, [])
        self.assertEqual(len(outcomes[0].layers), 1)
        self.assertTrue((self.output / "Game" / "readme.txt").is_file())
        self.assertTrue((self.output / "Game" / "Tool" / "update_7z").is_file())
        self.assertFalse((self.output / "Game" / "Tool" / "inner.txt").exists())

    def test_wrapper_with_inner_archive_and_notes_continues_extraction(self) -> None:
        workspace = self.build / "work"
        workspace.mkdir()
        game = workspace / "Game"
        game.mkdir()
        (game / "hello.txt").write_text("nested game payload\n")
        inner = self.build / "payload.7z"
        result = run_command(
            [
                find_7zz(),
                "a",
                "-bb0",
                "-pSECRET",
                str(inner),
                "Game",
            ],
            cwd=workspace,
        )
        self.assertEqual(result.returncode, 0, result.output)

        wrapper_source = self.build / "wrapper_source"
        wrapper_source.mkdir()
        shutil.copy2(inner, wrapper_source / "payload.7z")
        (wrapper_source / "文件说明.txt").write_text("说明文本\n")
        (wrapper_source / "游戏介绍.txt").write_text("介绍文本\n")
        outer_7z = self.build / "PC.7z"
        result = run_command(
            [
                find_7zz(),
                "a",
                "-bb0",
                "-pSECRET",
                str(outer_7z),
                "payload.7z",
                "文件说明.txt",
                "游戏介绍.txt",
            ],
            cwd=wrapper_source,
        )
        self.assertEqual(result.returncode, 0, result.output)
        outer = self.build / "PC.7zZ"
        outer_7z.rename(outer)

        outcomes = self.run_unpacker([outer], passwords=["SECRET"])

        self.assert_success(outcomes[0])
        self.assertEqual(len(outcomes[0].layers), 2)
        self.assertTrue((self.output / "Game" / "hello.txt").is_file())
        self.assertEqual(
            (self.output / "文件说明.txt").read_text(),
            "说明文本\n",
        )
        self.assertEqual(
            (self.output / "游戏介绍.txt").read_text(),
            "介绍文本\n",
        )
        self.assertFalse((self.output / "payload.7z").exists())

    def test_main_apk_and_exe_folder_are_moved_to_archive_level(self) -> None:
        outer = self.build / "programs.zip"
        entries = {
            "Tester/App.apk": b"apk bytes",
            "Tester/PC/Game.exe": b"MZ" + b"\x00" * 32,
            "Tester/PC/data.bin": b"game data",
            "Tester/PC/Tool/helper.exe": b"MZ" + b"\x00" * 16,
        }
        with zipfile.ZipFile(outer, "w", zipfile.ZIP_DEFLATED) as archive:
            for name, data in entries.items():
                archive.writestr(name, data)

        outcomes = self.run_unpacker([outer])

        self.assert_success(outcomes[0])
        self.assertTrue((self.output / "App.apk").is_file())
        self.assertTrue((self.output / "PC" / "Game.exe").is_file())
        self.assertTrue((self.output / "PC" / "data.bin").is_file())
        self.assertTrue((self.output / "PC" / "Tool" / "helper.exe").is_file())
        self.assertFalse((self.output / "Tester").exists())

    def test_main_exe_folder_prefers_largest_same_depth_folder(self) -> None:
        outer = self.build / "launchers.zip"
        entries = {
            "Pack/Main/Game.exe": b"MZ" + b"\x00" * 32,
            "Pack/Main/data.bin": b"x" * 8192,
            "Pack/Tools/helper.exe": b"MZ" + b"\x00" * 16,
            "Pack/Tools/data.bin": b"y",
        }
        with zipfile.ZipFile(outer, "w", zipfile.ZIP_DEFLATED) as archive:
            for name, data in entries.items():
                archive.writestr(name, data)

        outcomes = self.run_unpacker([outer])

        self.assert_success(outcomes[0])
        self.assertTrue((self.output / "Main" / "Game.exe").is_file())
        self.assertTrue((self.output / "Main" / "data.bin").is_file())
        self.assertTrue((self.output / "Pack" / "Tools" / "helper.exe").is_file())
        self.assertFalse((self.output / "Tools").exists())

    def test_main_apk_prefers_largest_same_depth_file(self) -> None:
        outer = self.build / "apks.zip"
        entries = {
            "Pack/Main.apk": b"a" * 8192,
            "Pack/Extra.apk": b"b" * 32,
        }
        with zipfile.ZipFile(outer, "w", zipfile.ZIP_DEFLATED) as archive:
            for name, data in entries.items():
                archive.writestr(name, data)

        outcomes = self.run_unpacker([outer])

        self.assert_success(outcomes[0])
        self.assertTrue((self.output / "Main.apk").is_file())
        self.assertTrue((self.output / "Pack" / "Extra.apk").is_file())

    def test_numbered_split_apk_set_is_moved_together(self) -> None:
        outer = self.build / "split_apk.zip"
        entries = {
            "Pack/App-0001-of-0002.apk": b"first apk part",
            "Pack/sub/App-0002-of-0002.apk": b"second apk part",
        }
        with zipfile.ZipFile(outer, "w", zipfile.ZIP_DEFLATED) as archive:
            for name, data in entries.items():
                archive.writestr(name, data)

        outcomes = self.run_unpacker([outer])

        self.assert_success(outcomes[0])
        self.assertTrue((self.output / "App-0001-of-0002.apk").is_file())
        self.assertTrue((self.output / "App-0002-of-0002.apk").is_file())
        self.assertFalse((self.output / "Pack").exists())

    def test_split_7z_is_grouped_and_extracted(self) -> None:
        source = self.build / "split_source"
        payload = source / "Payload"
        payload.mkdir(parents=True)
        expected: dict[str, bytes] = {}
        for index in range(3):
            name = f"file{index}.bin"
            data = os.urandom(90_000)
            (payload / name).write_bytes(data)
            expected[name] = data

        archive = self.build / "split.7z"
        result = run_command(
            [find_7zz(), "a", "-pSECRET", "-mhe=on", "-v100k", str(archive), "Payload"],
            cwd=source,
        )
        self.assertEqual(result.returncode, 0, result.output)
        volumes = sorted(self.build.glob("split.7z.*"))
        self.assertGreaterEqual(len(volumes), 2)

        outcomes = self.run_unpacker([volumes[0]], passwords=["SECRET"])

        self.assert_success(outcomes[0])
        for name, data in expected.items():
            self.assertEqual((self.output / "Payload" / name).read_bytes(), data)

    def test_split_7z_with_chinese_suffix_on_first_volume_is_grouped(self) -> None:
        source = self.build / "split_named_source"
        payload = source / "Payload"
        payload.mkdir(parents=True)
        (payload / "data.bin").write_bytes(os.urandom(300_000))

        archive = self.build / "split_named.7z"
        result = run_command(
            [find_7zz(), "a", "-pSECRET", "-mhe=on", "-v100k", str(archive), "Payload"],
            cwd=source,
        )
        self.assertEqual(result.returncode, 0, result.output)
        volumes = sorted(self.build.glob("split_named.7z.*"))
        self.assertGreaterEqual(len(volumes), 2)
        first = self.build / "split_named.7z.001"
        first.rename(self.build / "split_named.7z.001删除中文")

        downloads = self.build / "split_named_download"
        downloads.mkdir()
        for volume in sorted(self.build.glob("split_named.7z.*")):
            shutil.move(str(volume), str(downloads / volume.name))

        outcomes = self.run_unpacker([downloads], passwords=["SECRET"])

        self.assert_success(outcomes[0])
        self.assertTrue((self.output / "Payload" / "data.bin").is_file())

    def test_cross_directory_split_7z_is_grouped_and_extracted(self) -> None:
        source = self.build / "cross_source"
        payload = source / "Payload"
        payload.mkdir(parents=True)
        (payload / "Game.exe").write_bytes(b"MZ" + b"\x00" * 64)
        (payload / "data.bin").write_bytes(os.urandom(300_000))

        archive = self.build / "cross.7z"
        result = run_command(
            [find_7zz(), "a", "-pSECRET", "-mhe=on", "-v100k", str(archive), "Payload"],
            cwd=source,
        )
        self.assertEqual(result.returncode, 0, result.output)
        volumes = sorted(self.build.glob("cross.7z.*"))
        self.assertGreaterEqual(len(volumes), 2)

        outer = self.build / "cross.zip"
        with zipfile.ZipFile(outer, "w", zipfile.ZIP_DEFLATED) as wrapper:
            for index, volume in enumerate(volumes):
                directory = "wrap/put-here" if index == 0 else "wrap"
                wrapper.write(volume, f"{directory}/{volume.name}")

        outcomes = self.run_unpacker([outer], passwords=["SECRET"])

        self.assert_success(outcomes[0])
        self.assertTrue((self.output / "Payload" / "Game.exe").is_file())
        self.assertTrue((self.output / "Payload" / "data.bin").is_file())

    def test_rar_sfx_is_detected_on_macos(self) -> None:
        secret = self.build / "secret.txt"
        secret.write_text("inside rar sfx\n")
        shutil.copy2(
            PROJECT_ROOT / "vendor" / "rarlab" / "rar" / "default.sfx",
            self.build / "default.sfx",
        )
        sfx = self.build / "sfx_test.exe"
        result = run_command(
            [find_rar(), "a", "-pSECRET", "-sfx", str(sfx), "secret.txt"],
            cwd=self.build,
        )
        self.assertEqual(result.returncode, 0, result.output)

        outcomes = self.run_unpacker([sfx], passwords=["SECRET"])

        self.assert_success(outcomes[0])
        self.assertEqual((self.output / "secret.txt").read_text(), "inside rar sfx\n")

    def test_rar_falls_back_to_7zip_when_unrar_fails(self) -> None:
        workspace = self.build / "rar_fallback_work"
        workspace.mkdir()
        (workspace / "hello.txt").write_text("rar fallback payload\n")
        archive = self.build / "fallback.rar"
        result = run_command(
            [find_rar(), "a", "-pSECRET", str(archive), "hello.txt"],
            cwd=workspace,
        )
        self.assertEqual(result.returncode, 0, result.output)

        real_run_command = run_command

        def fake_run_command(args, **kwargs):
            if args[0] == find_unrar():
                return ToolResult(
                    tuple(str(arg) for arg in args),
                    9,
                    "Illegal byte sequence\n",
                )
            return real_run_command(args, **kwargs)

        with mock.patch(
            "dlunpack.extractors.run_command",
            side_effect=fake_run_command,
        ):
            outcomes = self.run_unpacker([archive], passwords=["SECRET"])

        self.assert_success(outcomes[0])
        self.assertEqual(
            (self.output / "hello.txt").read_text(),
            "rar fallback payload\n",
        )

    def test_encrypted_zip_is_extracted(self) -> None:
        zip_binary = shutil.which("zip")
        if not zip_binary:
            self.skipTest("zip command is not available")
        payload = self.build / "hello.txt"
        payload.write_text("encrypted zip payload\n")
        archive = self.build / "encrypted.zip"
        result = run_command(
            [zip_binary, "-q", "-P", "SECRET", str(archive), "hello.txt"],
            cwd=self.build,
        )
        self.assertEqual(result.returncode, 0, result.output)

        outcomes = self.run_unpacker([archive], passwords=["SECRET"])

        self.assert_success(outcomes[0])
        self.assertEqual(
            (self.output / "hello.txt").read_text(), "encrypted zip payload\n"
        )

    def test_encrypted_zip_with_legacy_chinese_password_is_extracted(self) -> None:
        zip_binary = shutil.which("zip")
        if not zip_binary or os.name != "posix":
            self.skipTest("POSIX zip command is not available")
        payload = self.build / "hello.txt"
        payload.write_text("legacy chinese password payload\n")
        archive = self.build / "encrypted-gbk.zip"
        # Info-ZIP uses the password bytes as provided. Legacy Chinese ZIPs
        # commonly store them in GBK rather than UTF-8.
        result = subprocess.run(
            [
                os.fsencode(zip_binary),
                b"-q",
                b"-P",
                "测试密码".encode("gbk"),
                b"-j",
                os.fsencode(archive),
                os.fsencode(payload),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout)

        outcomes = self.run_unpacker([archive], passwords=["测试密码"])

        self.assert_success(outcomes[0])
        self.assertEqual(
            (self.output / "hello.txt").read_text(),
            "legacy chinese password payload\n",
        )

    def test_zip_with_unsupported_method_and_image_prefix_falls_back_to_7zip(self) -> None:
        workspace = self.build / "ppmd_work"
        payload = workspace / "Game"
        payload.mkdir(parents=True)
        (payload / "hello.txt").write_text("ppmd data\n" * 20000)
        archive = self.build / "ppmd.zip"
        result = run_command(
            [
                find_7zz(),
                "a",
                "-tzip",
                "-mm=PPMd",
                str(archive),
                "Game",
            ],
            cwd=workspace,
        )
        self.assertEqual(result.returncode, 0, result.output)
        with zipfile.ZipFile(archive) as archived:
            self.assertIn(98, {info.compress_type for info in archived.infolist()})

        image = self.build / "photo.jpg"
        image.write_bytes(b"\xff\xd8\xff\xe0" + b"jpeg-prefix" * 2000 + archive.read_bytes())

        outcomes = self.run_unpacker([image])

        self.assert_success(outcomes[0])
        self.assertEqual(
            (self.output / "Game" / "hello.txt").read_text(),
            "ppmd data\n" * 20000,
        )

    def test_7z_data_only_encryption_is_retried(self) -> None:
        workspace = self.build / "work"
        workspace.mkdir()
        (workspace / "hello.txt").write_text("data encrypted\n")
        archive = self.build / "data-only.7z"
        result = run_command(
            [find_7zz(), "a", "-pSECRET", str(archive), "hello.txt"],
            cwd=workspace,
        )
        self.assertEqual(result.returncode, 0, result.output)

        outcomes = self.run_unpacker([archive], passwords=["WRONG", "SECRET"])

        self.assert_success(outcomes[0])
        self.assertEqual((self.output / "hello.txt").read_text(), "data encrypted\n")

    def test_rar_header_encryption_is_extracted(self) -> None:
        workspace = self.build / "work"
        workspace.mkdir()
        (workspace / "hello.txt").write_text("rar encrypted headers\n")
        archive = self.build / "header.rar"
        result = run_command(
            [find_rar(), "a", "-hpSECRET", str(archive), "hello.txt"],
            cwd=workspace,
        )
        self.assertEqual(result.returncode, 0, result.output)

        outcomes = self.run_unpacker([archive], passwords=["WRONG", "SECRET"])

        self.assert_success(outcomes[0])
        self.assertEqual(
            (self.output / "hello.txt").read_text(), "rar encrypted headers\n"
        )

    def test_directory_input_and_default_output_location(self) -> None:
        downloads = self.build / "downloads"
        downloads.mkdir()
        archive = downloads / "hello.zip"
        archive.write_bytes(make_zip_bytes({"hello.txt": b"hello\n"}))
        unpacker = Unpacker(
            vault=PasswordVault([]),
            prompt=None,
            output_dir=None,
            max_depth=10,
        )

        outcomes = unpacker.run([downloads])

        self.assertEqual(len(outcomes), 1)
        self.assert_success(outcomes[0])
        self.assertTrue((downloads / "hello.txt").is_file())
        self.assertTrue(archive.is_file())

    def test_existing_output_is_not_overwritten(self) -> None:
        archive = self.build / "hello.zip"
        archive.write_bytes(make_zip_bytes({"hello.txt": b"first\n"}))
        first = self.run_unpacker([archive])
        self.assert_success(first[0])
        (self.output / "hello.txt").write_text("keep me\n")

        second = self.run_unpacker([archive])

        self.assertEqual(second[0].status, "exists")
        self.assertEqual((self.output / "hello.txt").read_text(), "keep me\n")


if __name__ == "__main__":
    unittest.main()
