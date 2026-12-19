"""Passwordless per-folder ZIP creation."""

from __future__ import annotations

import os
import tempfile
import zipfile
from pathlib import Path

from .tools import find_7zz, run_command


class CompressionError(RuntimeError):
    def __init__(self, message: str, *, output: str = "") -> None:
        super().__init__(message)
        self.output = output


def zip_folder(folder: Path, *, overwrite: bool = False) -> Path | None:
    """Create a passwordless ``<folder>.zip`` next to the folder.

    The archive contains the folder itself as its top-level entry, matching
    Finder's "Compress ..." shape. Returns None when the target already
    exists and overwrite is False.
    """
    folder = Path(folder).expanduser().resolve()
    if not folder.is_dir():
        raise CompressionError(f"Not a folder: {folder}")
    if not folder.name:
        raise CompressionError(f"Invalid folder: {folder}")

    target = folder.parent / f"{folder.name}.zip"
    if target.exists():
        if target.is_dir():
            raise CompressionError(f"Target is a directory: {target}")
        if not overwrite:
            return None

    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{folder.name}.",
        suffix=".zip.tmp",
        dir=str(folder.parent),
    )
    os.close(descriptor)
    temporary_path = Path(temporary_name)
    temporary_path.unlink(missing_ok=True)
    try:
        result = run_command(
            [
                find_7zz(),
                "a",
                "-tzip",
                "-mx=5",
                "-bb0",
                "-y",
                str(temporary_path),
                folder.name,
            ],
            cwd=folder.parent,
        )
        if result.returncode != 0 or not temporary_path.is_file():
            excerpt = "\n".join(result.output.strip().splitlines()[-8:])
            raise CompressionError(
                f"Compression failed for {folder} (exit {result.returncode}):\n{excerpt}",
                output=result.output,
            )
        if not zipfile.is_zipfile(temporary_path):
            raise CompressionError(
                f"7-Zip did not produce a valid zip for {folder}",
                output=result.output,
            )
        os.replace(temporary_path, target)
        return target
    finally:
        temporary_path.unlink(missing_ok=True)
