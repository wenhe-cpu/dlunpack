"""Password candidate handling and persistent password memory."""

from __future__ import annotations

import json
import os
import re
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Iterable


class PasswordVault:
    """An ordered, in-memory set of password candidates.

    Passwords from the command line are tried in the given order. A password
    that opens one layer is promoted so later layers try it first.
    """

    def __init__(
        self,
        passwords: Iterable[str] = (),
        *,
        on_success: Callable[[str], None] | None = None,
    ) -> None:
        self._passwords: list[str] = []
        self._successful: list[str] = []
        self._on_success = on_success
        for password in passwords:
            self.add(password)

    def add(self, password: str, *, front: bool = False) -> None:
        if not password:
            return
        if password in self._passwords:
            if front:
                self._passwords.remove(password)
                self._passwords.insert(0, password)
            return
        if front:
            self._passwords.insert(0, password)
        else:
            self._passwords.append(password)

    def remember_success(self, password: str | None) -> None:
        if not password:
            return
        newly_successful = password not in self._successful
        self.add(password, front=True)
        if newly_successful:
            self._successful.append(password)
            if self._on_success is not None:
                self._on_success(password)

    def candidates(self) -> list[str]:
        return list(self._passwords)

    @property
    def successful(self) -> tuple[str, ...]:
        return tuple(self._successful)

    def __len__(self) -> int:
        return len(self._passwords)


def load_password_file(path: Path) -> list[str]:
    """Load one password per line. Blank lines are ignored."""
    text = path.read_text(encoding="utf-8")
    return [line for line in text.splitlines() if line]


_SIDECAR_PASSWORD_RE = re.compile(
    r"^解压密码(?:\s*[:：]\s*|\s+)(.+?)\s*$"
)


def load_sidecar_passwords(directory: Path) -> list[str]:
    """Read passwords encoded in sibling filenames such as “解压密码  abc”."""
    try:
        entries = sorted(
            directory.iterdir(),
            key=lambda path: path.name.casefold(),
        )
    except OSError:
        return []
    passwords: list[str] = []
    for entry in entries:
        if not entry.is_file():
            continue
        match = _SIDECAR_PASSWORD_RE.match(entry.name)
        if match is None:
            continue
        password = match.group(1).strip()
        if password and password not in passwords:
            passwords.append(password)
    return passwords


class PasswordStoreError(RuntimeError):
    """Raised when the persistent password store cannot be read or written."""


def default_password_store_path() -> Path:
    if sys.platform == "darwin":
        root = Path.home() / "Library" / "Application Support" / "dlunpack"
    else:
        config_root = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
        root = config_root / "dlunpack"
    return root / "passwords.json"


class FilePasswordStore:
    """A private local JSON file containing previously successful passwords.

    Passwords are stored newest-first. The file is written with mode 0600.
    It is deliberately not a system keychain integration yet; this makes the
    storage location transparent and lets the user inspect or remove it.
    """

    VERSION = 1

    def __init__(self, path: Path) -> None:
        self.path = Path(path).expanduser()

    def load(self) -> list[str]:
        if not self.path.exists():
            return []
        try:
            raw = self.path.read_text(encoding="utf-8")
            data = json.loads(raw)
        except (OSError, json.JSONDecodeError) as exc:
            raise PasswordStoreError(f"Cannot read password store {self.path}: {exc}") from exc
        if not isinstance(data, dict):
            raise PasswordStoreError(f"Invalid password store format: {self.path}")
        passwords = data.get("passwords")
        if not isinstance(passwords, list) or not all(isinstance(item, str) for item in passwords):
            raise PasswordStoreError(f"Invalid password list in {self.path}")
        return list(dict.fromkeys(item for item in passwords if item))

    def remember(self, password: str) -> bool:
        return self.add(password, front=True)

    def add(self, password: str, *, front: bool = True) -> bool:
        if not password:
            return False
        passwords = self.load()
        if password in passwords:
            return False
        if front:
            self._write([password, *passwords])
        else:
            self._write([*passwords, password])
        return True

    def replace(self, passwords: Iterable[str]) -> None:
        """Replace the whole list while preserving the caller's order."""
        normalized = list(dict.fromkeys(password for password in passwords if password))
        self._write(normalized)

    def clear(self) -> None:
        try:
            self.path.unlink(missing_ok=True)
        except OSError as exc:
            raise PasswordStoreError(f"Cannot clear password store {self.path}: {exc}") from exc

    def _write(self, passwords: list[str]) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            descriptor, temporary_name = tempfile.mkstemp(
                prefix=".passwords-",
                dir=str(self.path.parent),
            )
            temporary_path = Path(temporary_name)
            try:
                os.fchmod(descriptor, 0o600)
                with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                    json.dump(
                        {"version": self.VERSION, "passwords": passwords},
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
        except OSError as exc:
            raise PasswordStoreError(f"Cannot write password store {self.path}: {exc}") from exc
