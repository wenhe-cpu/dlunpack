"""Persistent GUI preferences (non-sensitive)."""

from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path


def default_settings_path() -> Path:
    override = os.environ.get("DLUNPACK_SETTINGS_PATH")
    if override:
        return Path(override).expanduser()
    if sys.platform == "darwin":
        root = Path.home() / "Library" / "Application Support" / "dlunpack"
    else:
        root = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "dlunpack"
    return root / "settings.json"


class LastFolderStore:
    """Remember the directory used by the last file/folder chooser."""

    VERSION = 1

    def __init__(self, path: Path) -> None:
        self.path = Path(path).expanduser()
        self._last_folder = self._load()

    @property
    def last_folder(self) -> Path | None:
        folder = self._last_folder
        if folder is not None and folder.is_dir():
            return folder
        return None

    def remember(self, folder: Path) -> None:
        path = Path(folder).expanduser()
        if not path.is_absolute():
            path = path.absolute()
        if not path.is_dir():
            return
        self._last_folder = path
        try:
            self._write(path)
        except OSError:
            # Directory memory is a convenience; never break extraction for it.
            pass

    def _load(self) -> Path | None:
        if not self.path.exists():
            return None
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        if not isinstance(data, dict):
            return None
        value = data.get("last_folder")
        if not isinstance(value, str) or not value:
            return None
        folder = Path(value).expanduser()
        return folder if folder.is_dir() else None

    def _write(self, folder: Path) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=".settings-",
            dir=str(self.path.parent),
        )
        temporary_path = Path(temporary_name)
        try:
            os.fchmod(descriptor, 0o600)
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                json.dump(
                    {
                        "version": self.VERSION,
                        "last_folder": str(folder),
                    },
                    handle,
                    ensure_ascii=False,
                    indent=2,
                )
                handle.write("\n")
            os.replace(temporary_path, self.path)
            os.chmod(self.path, 0o600)
        except Exception:
            try:
                os.close(descriptor)
            except OSError:
                pass
            temporary_path.unlink(missing_ok=True)
            raise

