"""Command-line interface for dlunpack."""

from __future__ import annotations

import argparse
import getpass
import logging
import os
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .passwords import (
    FilePasswordStore,
    PasswordStoreError,
    PasswordVault,
    default_password_store_path,
    load_password_file,
)
from .pipeline import Unpacker


LOGGER = logging.getLogger("dlunpack")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dlunpack",
        description="自动识别并递归解压下载的压缩包。结果默认放回源文件所在目录。",
    )
    parser.add_argument("paths", nargs="+", type=Path, help="压缩包文件或下载目录")
    parser.add_argument(
        "-p",
        "--password",
        action="append",
        default=[],
        help="已知密码，可重复指定；会在每个加密层自动尝试",
    )
    parser.add_argument(
        "--password-file",
        action="append",
        default=[],
        type=Path,
        help="每行一个密码的文本文件，可重复指定",
    )
    password_store = parser.add_mutually_exclusive_group()
    password_store.add_argument(
        "--password-store",
        type=Path,
        help="指定密码记录文件（默认 ~/Library/Application Support/dlunpack/passwords.json）",
    )
    password_store.add_argument(
        "--no-password-store",
        action="store_true",
        help="本次不读取也不保存密码记录",
    )
    parser.add_argument(
        "-o",
        "--output-dir",
        type=Path,
        help="测试用：把所有最终结果放到指定目录（默认放回源文件所在目录）",
    )
    parser.add_argument(
        "--recursive",
        action="store_true",
        help="传入目录时递归查找压缩包",
    )
    parser.add_argument(
        "--max-depth",
        type=int,
        default=10,
        help="最大嵌套解压层数（默认 10）",
    )
    parser.add_argument(
        "--no-prompts",
        action="store_true",
        help="缺少密码时直接失败，不交互询问",
    )
    parser.add_argument(
        "--keep-workdir",
        action="store_true",
        help="失败时保留临时工作目录，便于排查",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="输出更多调试信息")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def _resolve_password_store_path(args: argparse.Namespace) -> Path:
    if args.password_store:
        return args.password_store.expanduser().resolve()
    environment_value = os.environ.get("DLUNPACK_PASSWORD_STORE")
    if environment_value:
        return Path(environment_value).expanduser().resolve()
    return default_password_store_path()


def _load_passwords(args: argparse.Namespace) -> PasswordVault:
    passwords = list(args.password)
    for password_file in args.password_file:
        try:
            passwords.extend(load_password_file(password_file))
        except OSError as exc:
            raise SystemExit(f"无法读取密码文件 {password_file}: {exc}") from exc

    if args.no_password_store:
        return PasswordVault(passwords)

    store = FilePasswordStore(_resolve_password_store_path(args))
    try:
        stored = store.load()
    except PasswordStoreError as exc:
        LOGGER.warning("密码记录读取失败，本次不会自动尝试历史密码: %s", exc)
        return PasswordVault(passwords)

    if stored:
        LOGGER.info("已加载 %d 个历史密码候选", len(stored))

    def remember(password: str) -> None:
        try:
            added = store.remember(password)
        except PasswordStoreError as exc:
            LOGGER.warning("密码记录写入失败，本次仍继续使用该密码: %s", exc)
            return
        if added:
            LOGGER.info("已记住本次成功使用的密码，下次会自动尝试")

    return PasswordVault([*passwords, *stored], on_success=remember)


def _prompt_for_password(label: str) -> str | None:
    try:
        value = getpass.getpass(f"需要密码 [{label}]：")
    except EOFError:
        return None
    return value or None


def _print_summary(outcomes: Sequence) -> None:
    for outcome in outcomes:
        if outcome.status == "success":
            names = ", ".join(str(path) for path in outcome.outputs)
            print(f"完成: {outcome.source} -> {names}")
        elif outcome.status == "empty":
            print(f"完成但无输出: {outcome.source}")
        elif outcome.status == "exists":
            print(f"跳过（目标已存在）: {outcome.source}")
        elif outcome.status == "partial":
            moved = ", ".join(str(path) for path in outcome.outputs)
            existing = ", ".join(str(path) for path in outcome.existing)
            print(f"部分完成: {outcome.source} 新增={moved} 已存在={existing}")
        elif outcome.status == "ignored":
            print(f"忽略: {outcome.source} ({outcome.error})")
        elif outcome.status == "failed":
            print(f"失败: {outcome.source}\n  {outcome.error}")
        else:
            print(f"{outcome.status}: {outcome.source}")


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(message)s",
        stream=sys.stderr,
        force=True,
    )
    if args.max_depth < 1:
        parser.error("--max-depth 必须大于等于 1")

    vault = _load_passwords(args)
    prompt = None
    if not args.no_prompts and sys.stdin.isatty():
        prompt = _prompt_for_password

    unpacker = Unpacker(
        vault=vault,
        prompt=prompt,
        output_dir=args.output_dir,
        recursive=args.recursive,
        max_depth=args.max_depth,
        keep_workdir=args.keep_workdir,
    )
    try:
        outcomes = unpacker.run(args.paths)
    except KeyboardInterrupt:
        print("\n已取消", file=sys.stderr)
        return 130

    _print_summary(outcomes)
    if any(
        outcome.status == "failed"
        or (outcome.status == "ignored" and not outcome.source.exists())
        for outcome in outcomes
    ):
        return 1
    return 0
