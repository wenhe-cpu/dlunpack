"""Archive extraction backends and password retry logic."""

from __future__ import annotations

import bz2
import logging
import os
import re
import shutil
import struct
import tempfile
import zipfile
import zlib
from pathlib import Path
from typing import Callable

from .detect import Archive
from .passwords import PasswordVault
from .tools import find_7zz, find_lz4, find_unrar, run_command


LOGGER = logging.getLogger(__name__)

PasswordPrompt = Callable[[str], str | None]

_SPLIT_VOLUME_RE = re.compile(
    r"^(?P<stem>.+\.(?:7z|zip))\.(?P<index>\d{3,})(?P<suffix>.*)$",
    re.IGNORECASE,
)


class ExtractionError(RuntimeError):
    def __init__(self, message: str, *, output: str = "") -> None:
        super().__init__(message)
        self.output = output


class PasswordRequired(ExtractionError):
    pass


class UnsupportedArchive(ExtractionError):
    pass


_ZIP_PASSWORD_ENCODINGS = (
    "utf-8",
    "gbk",
    "gb18030",
    "big5",
    "cp437",
    "latin-1",
)


def _zip_password_candidates(password: str) -> tuple[bytes, ...]:
    """Encode a password the way common ZIP tools may have written it.

    ZIP's traditional encryption stores the password as raw bytes. Modern
    tools use UTF-8, while older Chinese Windows tools commonly use GBK (or
    GB18030), and legacy Western tools use CP437/Latin-1.  The same Unicode
    password can therefore open an archive only under one of these byte
    representations.
    """
    candidates: list[bytes] = []
    for encoding in _ZIP_PASSWORD_ENCODINGS:
        try:
            encoded = password.encode(encoding)
        except UnicodeEncodeError:
            continue
        if encoded and encoded not in candidates:
            candidates.append(encoded)
    return tuple(candidates)


def _zip_extra_field_ids(extra: bytes):
    offset = 0
    while offset + 4 <= len(extra):
        field_id, size = struct.unpack_from("<HH", extra, offset)
        offset += 4
        if offset + size > len(extra):
            break
        yield field_id
        offset += size


def _zip_entry_uses_aes(info: zipfile.ZipInfo) -> bool:
    return info.compress_type == 99 or 0x9901 in set(
        _zip_extra_field_ids(info.extra)
    )


def _zip_password_failure(exc: BaseException) -> bool:
    if isinstance(exc, ExtractionError) and exc.__cause__ is not None:
        exc = exc.__cause__
    if isinstance(exc, (RuntimeError, zipfile.BadZipFile)):
        message = str(exc).lower()
        return (
            "password" in message
            or "encrypted" in message
            or "crc" in message
        )
    return isinstance(exc, (zlib.error, EOFError))


def _looks_like_password_error(kind: str, output: str) -> bool:
    text = output.lower()
    if kind == "7z":
        markers = (
            "wrong password",
            "headers error",
            "cannot open encrypted archive",
            "data error in encrypted file",
        )
    elif kind == "rar":
        markers = ("incorrect password", "wrong password", "encrypted headers")
    elif kind == "zip":
        markers = (
            "wrong password",
            "incorrect password",
            "unable to get password",
            "cannot open encrypted archive",
            "data error in encrypted file",
        )
    else:
        markers = ()
    return any(marker in text for marker in markers)


def _tool_command(
    kind: str,
    archive: Archive,
    destination: Path,
    password: str | None,
) -> list[str]:
    password_value = password if password is not None else "-"
    if kind in ("7z", "zip"):
        return [
            find_7zz(),
            "x",
            "-y",
            f"-p{password_value}",
            f"-o{destination}",
            str(archive.primary),
        ]
    if kind == "rar":
        return [
            find_unrar(),
            "x",
            "-y",
            "-o+",
            "-idq",
            f"-p{password_value}",
            str(archive.primary),
            str(destination) + "/",
        ]
    raise UnsupportedArchive(f"Unsupported archive kind: {kind}")


def _extract_zip_python(
    archive: Archive,
    destination: Path,
    *,
    password: bytes | None = None,
) -> None:
    destination = destination.resolve()
    try:
        with zipfile.ZipFile(archive.primary) as archive_zip:
            for info in archive_zip.infolist():
                target = (destination / info.filename).resolve()
                if not target.is_relative_to(destination):
                    raise UnsupportedArchive(
                        f"Refusing ZIP entry outside destination: {info.filename}"
                    )
                archive_zip.extract(info, destination, pwd=password)
    except (zipfile.BadZipFile, RuntimeError, NotImplementedError) as exc:
        raise ExtractionError(f"ZIP extraction failed for {archive.label}: {exc}") from exc
    except OSError as exc:
        raise ExtractionError(f"ZIP extraction failed for {archive.label}: {exc}") from exc


def _extract_bzip2(archive: Archive, work_root: Path) -> Path:
    destination = Path(tempfile.mkdtemp(prefix="attempt-", dir=str(work_root)))
    name = archive.primary.name
    if name.lower().endswith(".bz2"):
        output_name = name[:-4] or "payload"
    else:
        output_name = f"{name}.out" if name else "payload"
    output = destination / output_name
    try:
        with bz2.open(archive.primary, "rb") as source, output.open("wb") as target:
            shutil.copyfileobj(source, target, 1024 * 1024)
    except (OSError, EOFError) as exc:
        shutil.rmtree(destination, ignore_errors=True)
        raise ExtractionError(
            f"BZIP2 extraction failed for {archive.label}: {exc}"
        ) from exc
    return destination


def _extract_lz4(archive: Archive, work_root: Path) -> Path:
    destination = Path(tempfile.mkdtemp(prefix="attempt-", dir=str(work_root)))
    name = archive.primary.name
    if name.lower().endswith(".lz4"):
        output_name = name[:-4] or "payload"
    else:
        output_name = f"{name}.out" if name else "payload"
    output = destination / output_name
    result = run_command(
        [find_lz4(), "-d", "-f", str(archive.primary), str(output)]
    )
    if result.returncode != 0 or not output.is_file():
        shutil.rmtree(destination, ignore_errors=True)
        excerpt = "\n".join(result.output.strip().splitlines()[-8:])
        raise ExtractionError(
            f"LZ4 extraction failed for {archive.label} "
            f"(exit {result.returncode}):\n{excerpt}",
            output=result.output,
        )
    return destination


_PYTHON_ZIP_METHODS = {
    zipfile.ZIP_STORED,
    zipfile.ZIP_DEFLATED,
    zipfile.ZIP_BZIP2,
    zipfile.ZIP_LZMA,
}


def _zip_requires_7zip(path: Path) -> bool:
    try:
        with zipfile.ZipFile(path) as archive_zip:
            return any(
                info.compress_type not in _PYTHON_ZIP_METHODS
                or _zip_entry_uses_aes(info)
                or bool(info.flag_bits & 0x40)
                for info in archive_zip.infolist()
            )
    except (zipfile.BadZipFile, OSError):
        return False


def _zip_has_encrypted_entries(path: Path) -> bool:
    try:
        with zipfile.ZipFile(path) as archive_zip:
            return any(
                bool(info.flag_bits & 0x1)
                for info in archive_zip.infolist()
            )
    except (zipfile.BadZipFile, OSError):
        return False


def _prepare_embedded_zip(archive: Archive, work_root: Path) -> Archive:
    """Carve an appended ZIP out of its container before 7-Zip runs.

    7-Zip cannot open a ZIP that has an arbitrary video/image prefix, while
    Python's zipfile can locate its central directory.  When password
    protection forces the 7-Zip path, copy only the ZIP payload to a
    temporary file first.
    """
    try:
        with zipfile.ZipFile(archive.primary) as archive_zip:
            offsets = [
                info.header_offset
                for info in archive_zip.infolist()
                if info.header_offset >= 0
            ]
    except (zipfile.BadZipFile, OSError) as exc:
        raise ExtractionError(
            f"Cannot inspect embedded ZIP {archive.primary}: {exc}"
        ) from exc
    if not offsets:
        return archive
    start = min(offsets)
    if start <= 0:
        return archive

    descriptor, temporary_name = tempfile.mkstemp(
        prefix="embedded-",
        suffix=".zip",
        dir=str(work_root),
    )
    os.close(descriptor)
    carved = Path(temporary_name)
    try:
        with archive.primary.open("rb") as source, carved.open("wb") as target:
            source.seek(start)
            shutil.copyfileobj(source, target, 1024 * 1024)
    except OSError as exc:
        carved.unlink(missing_ok=True)
        raise ExtractionError(
            f"Cannot carve embedded ZIP {archive.primary}: {exc}"
        ) from exc
    return Archive(
        "zip",
        carved,
        parts=(carved,),
        sfx=archive.sfx,
        split=archive.split,
    )


def _normalize_split_volumes(archive: Archive, work_root: Path) -> Archive:
    """Expose split volumes under standard names for 7-Zip.

    Some packs rename only the first volume, for example
    ``payload.7z.001删除中文``, while leaving the others as ``.002``.
    WinRAR copes with this; 7-Zip only searches for matching standard names.
    Hard links keep the extraction temporary and avoid copying large volumes.
    """
    if not archive.split:
        return archive
    matched: list[tuple[int, str, Path]] = []
    stem: str | None = None
    for part in archive.parts:
        match = _SPLIT_VOLUME_RE.match(part.name)
        if match is None:
            return archive
        if stem is None:
            stem = match.group("stem")
        elif match.group("stem").casefold() != stem.casefold():
            return archive
        matched.append((int(match.group("index")), match.group("suffix"), part))
    parents = {part.parent for part in archive.parts}
    if not matched or (
        all(not suffix for _, suffix, _ in matched) and len(parents) == 1
    ):
        return archive
    assert stem is not None
    normalized_root = Path(
        tempfile.mkdtemp(prefix="normalized-", dir=str(work_root))
    )
    normalized_parts: list[Path] = []
    for index, _, part in sorted(matched, key=lambda item: (item[0], item[2].name)):
        target = normalized_root / f"{stem}.{index:03d}"
        try:
            os.link(part, target)
        except OSError:
            target.symlink_to(part.resolve())
        normalized_parts.append(target)
    return Archive(
        archive.kind,
        normalized_parts[0],
        tuple(normalized_parts),
        sfx=archive.sfx,
        split=True,
    )


def _attempt_with_7zip(
    archive: Archive,
    work_root: Path,
    password: str | None,
    *,
    label: str,
) -> Path:
    attempt_dir = Path(tempfile.mkdtemp(prefix="attempt-", dir=str(work_root)))
    command = _tool_command("7z", archive, attempt_dir, password)
    result = run_command(command)
    if result.returncode == 0:
        return attempt_dir

    shutil.rmtree(attempt_dir, ignore_errors=True)
    if _looks_like_password_error("7z", result.output):
        raise PasswordRequired(f"Password required for {label}", output=result.output)
    excerpt = "\n".join(result.output.strip().splitlines()[-8:])
    raise ExtractionError(
        f"7-Zip fallback extraction failed for {label} "
        f"(exit {result.returncode}):\n{excerpt}",
        output=result.output,
    )


def _attempt_with_tool(
    kind: str,
    archive: Archive,
    work_root: Path,
    password: str | None,
    *,
    label: str,
) -> Path:
    attempt_dir = Path(tempfile.mkdtemp(prefix="attempt-", dir=str(work_root)))
    command = _tool_command(kind, archive, attempt_dir, password)
    result = run_command(command)
    if result.returncode == 0:
        return attempt_dir

    shutil.rmtree(attempt_dir, ignore_errors=True)
    if _looks_like_password_error(kind, result.output):
        raise PasswordRequired(f"Password required for {label}", output=result.output)
    if kind == "rar":
        LOGGER.info("unrar 解压异常，改用 7-Zip 重试: %s", label)
        return _attempt_with_7zip(archive, work_root, password, label=label)
    excerpt = "\n".join(result.output.strip().splitlines()[-8:])
    raise ExtractionError(
        f"{kind.upper()} extraction failed for {label} "
        f"(exit {result.returncode}):\n{excerpt}",
        output=result.output,
    )


def _extract_with_tool_attempts(
    kind: str,
    archive: Archive,
    work_root: Path,
    vault: PasswordVault,
    prompt: PasswordPrompt | None,
    *,
    label: str,
    max_prompts: int,
) -> Path:
    tried: set[str | None] = set()
    last_password_error: PasswordRequired | None = None

    def attempt(password: str | None) -> Path | None:
        nonlocal last_password_error
        if password in tried:
            return None
        tried.add(password)
        try:
            return _attempt_with_tool(kind, archive, work_root, password, label=label)
        except PasswordRequired as exc:
            last_password_error = exc
            return None

    # Most layers are unencrypted. Try that first so a password is not
    # accidentally required for, or tried against, an unencrypted archive.
    result = attempt(None)
    if result is not None:
        return result

    if last_password_error is None:
        # The failure was not a password failure; _attempt_with_tool raised.
        raise AssertionError("unreachable")

    prompted = 0
    while True:
        for password in vault.candidates():
            result = attempt(password)
            if result is not None:
                vault.remember_success(password)
                return result

        if prompt is None or prompted >= max_prompts:
            raise PasswordRequired(last_password_error.args[0], output=last_password_error.output)

        prompted += 1
        password = prompt(label)
        if password is None:
            raise PasswordRequired(f"Password prompt cancelled for {label}")
        result = attempt(password)
        if result is not None:
            vault.remember_success(password)
            return result


def _extract_with_python_zip_attempts(
    archive: Archive,
    work_root: Path,
    vault: PasswordVault,
    prompt: PasswordPrompt | None,
    *,
    label: str,
    max_prompts: int,
) -> Path:
    """Extract a legacy ZipCrypto ZIP, retrying password encodings."""
    tried: set[bytes | None] = set()
    last_password_error: BaseException | None = None

    def attempt(password: str | None) -> Path | None:
        nonlocal last_password_error
        candidates: tuple[bytes | None, ...]
        if password is None:
            candidates = (None,)
        else:
            candidates = _zip_password_candidates(password)
        for encoded in candidates:
            if encoded in tried:
                continue
            tried.add(encoded)
            destination = Path(
                tempfile.mkdtemp(prefix="attempt-", dir=str(work_root))
            )
            try:
                _extract_zip_python(archive, destination, password=encoded)
            except Exception as exc:
                shutil.rmtree(destination, ignore_errors=True)
                if _zip_password_failure(exc):
                    last_password_error = exc
                    continue
                raise
            return destination
        return None

    result = attempt(None)
    if result is not None:
        return result
    if last_password_error is None:
        raise AssertionError("unreachable")

    prompted = 0
    while True:
        for password in vault.candidates():
            result = attempt(password)
            if result is not None:
                vault.remember_success(password)
                return result

        if prompt is None or prompted >= max_prompts:
            raise PasswordRequired(
                f"Password required for {label}",
                output=str(last_password_error),
            )

        prompted += 1
        password = prompt(label)
        if password is None:
            raise PasswordRequired(f"Password prompt cancelled for {label}")
        result = attempt(password)
        if result is not None:
            vault.remember_success(password)
            return result


def extract_archive(
    archive: Archive,
    work_root: Path,
    *,
    vault: PasswordVault,
    prompt: PasswordPrompt | None = None,
    label: str | None = None,
    max_prompts: int = 3,
) -> Path:
    """Extract one archive into a fresh directory under work_root.

    Returns the directory containing the extracted tree. The caller is
    responsible for merging or moving that directory and cleaning it up.
    """
    work_root = work_root.resolve()
    work_root.mkdir(parents=True, exist_ok=True)
    label = label or archive.label

    if archive.kind == "bz2":
        return _extract_bzip2(archive, work_root)

    if archive.kind == "lz4":
        return _extract_lz4(archive, work_root)

    if archive.split and archive.kind in ("7z", "zip"):
        archive = _normalize_split_volumes(archive, work_root)

    if archive.kind == "zip" and not archive.split:
        if not _zip_requires_7zip(archive.primary):
            if _zip_has_encrypted_entries(archive.primary):
                return _extract_with_python_zip_attempts(
                    archive,
                    work_root,
                    vault,
                    prompt,
                    label=label,
                    max_prompts=max_prompts,
                )
            destination = Path(tempfile.mkdtemp(prefix="attempt-", dir=str(work_root)))
            try:
                _extract_zip_python(archive, destination)
            except Exception:
                shutil.rmtree(destination, ignore_errors=True)
                raise
            return destination
        # Password-protected ZIPs or ZIPs using compression methods that
        # Python does not support are handled by 7-Zip below.  If the ZIP
        # sits behind a video/image prefix, 7-Zip needs a carved copy.
        archive = _prepare_embedded_zip(archive, work_root)

    if archive.kind in ("7z", "rar", "zip"):
        return _extract_with_tool_attempts(
            archive.kind,
            archive,
            work_root,
            vault,
            prompt,
            label=label,
            max_prompts=max_prompts,
        )

    raise UnsupportedArchive(f"Unsupported archive kind: {archive.kind}")
