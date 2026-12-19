"""Locate and invoke the external archive tools."""

from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence


PROJECT_ROOT = Path(__file__).resolve().parent.parent
VENDOR_DIR = PROJECT_ROOT / "vendor"


class ToolNotFound(RuntimeError):
    """Raised when a required extraction tool cannot be found."""


@dataclass(frozen=True)
class ToolResult:
    args: tuple[str, ...]
    returncode: int
    output: str

    @property
    def ok(self) -> bool:
        return self.returncode == 0


def _existing_executable(path: str | Path) -> str | None:
    path = Path(path)
    if path.is_file() and os.access(path, os.X_OK):
        return str(path)
    return None


def _find_tool(env_var: str, candidates: Sequence[str | Path], fallback_names: Sequence[str]) -> str:
    override = os.environ.get(env_var)
    if override:
        found = _existing_executable(override)
        if found:
            return found
        raise ToolNotFound(f"{env_var} points to a non-executable file: {override}")

    for candidate in candidates:
        found = _existing_executable(candidate)
        if found:
            return found

    for name in fallback_names:
        found = shutil.which(name)
        if found:
            return found

    raise ToolNotFound(
        f"Could not find {fallback_names[0]}. Put it on PATH, set {env_var}, "
        f"or place the vendored tool under {VENDOR_DIR}."
    )


def find_7zz() -> str:
    return _find_tool(
        "DLUNPACK_7ZZ",
        (
            VENDOR_DIR / "7zip" / "7zz",
            PROJECT_ROOT.parent / ".tools" / "7zip" / "7zz",
        ),
        ("7zz", "7z"),
    )


def find_unrar() -> str:
    return _find_tool(
        "DLUNPACK_UNRAR",
        (
            VENDOR_DIR / "rarlab" / "rar" / "unrar",
            PROJECT_ROOT.parent / ".tools" / "rarlab" / "rar" / "unrar",
        ),
        ("unrar",),
    )


def find_lz4() -> str:
    return _find_tool(
        "DLUNPACK_LZ4",
        (
            VENDOR_DIR / "lz4" / "lz4",
            PROJECT_ROOT.parent / ".tools" / "lz4" / "lz4",
        ),
        ("lz4",),
    )


def find_rar() -> str:
    return _find_tool(
        "DLUNPACK_RAR",
        (
            VENDOR_DIR / "rarlab" / "rar" / "rar",
            PROJECT_ROOT.parent / ".tools" / "rarlab" / "rar" / "rar",
        ),
        ("rar",),
    )


def find_unzip() -> str:
    return _find_tool(
        "DLUNPACK_UNZIP",
        ("/usr/bin/unzip",),
        ("unzip",),
    )


def redact_args(args: Sequence[str]) -> list[str]:
    """Hide values passed with the RAR/7-Zip password switches."""
    redacted: list[str] = []
    for arg in args:
        if arg.startswith("-p"):
            redacted.append("-p***")
        else:
            redacted.append(arg)
    return redacted


def run_command(
    args: Sequence[str],
    *,
    cwd: str | Path | None = None,
    timeout: float | None = None,
    env: dict[str, str] | None = None,
) -> ToolResult:
    """Run a command without ever waiting for interactive input."""
    argv = [str(arg) for arg in args]
    run_env = os.environ.copy()
    if env:
        run_env.update(env)
    completed = subprocess.run(
        argv,
        cwd=str(cwd) if cwd is not None else None,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=run_env,
        timeout=timeout,
        check=False,
    )
    return ToolResult(tuple(argv), completed.returncode, completed.stdout or "")
