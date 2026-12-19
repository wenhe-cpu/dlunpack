"""Read-only archive detection and split-volume grouping."""

from __future__ import annotations

import re
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Sequence


SEVEN_ZIP_MAGIC = b"7z\xbc\xaf\x27\x1c"
RAR4_MAGIC = b"Rar!\x1a\x07\x00"
RAR5_MAGIC = b"Rar!\x1a\x07\x01\x00"
BZIP2_MAGIC = b"BZh"
LZ4_MAGIC = b"\x04\x22\x4d\x18"
ZIP_MAGICS = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
EXECUTABLE_MAGICS = (
    b"MZ",
    b"\x7fELF",
    b"\xfe\xed\xfa\xce",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
)

_EMBEDDED_SCAN_LIMIT = 8 * 1024 * 1024

_WRAPPER_COMPANION_SUFFIXES = {
    ".txt",
    ".nfo",
    ".url",
    ".md",
    ".html",
    ".htm",
    ".rtf",
    ".pdf",
    ".jpg",
    ".jpeg",
    ".png",
    ".gif",
    ".webp",
    ".bmp",
}
_WRAPPER_COMPANION_LIMIT = 5

_METADATA_NAMES = {".DS_Store", "Thumbs.db", "desktop.ini"}

# Package formats that are ZIP-like but are normally final deliverables.
_FINAL_ARTIFACT_SUFFIXES = {
    ".apk",
    ".ipa",
    ".jar",
    ".war",
    ".ear",
    ".xpi",
    ".crx",
    ".vsix",
    ".whl",
    ".egg",
    ".nupkg",
    ".appx",
    ".msix",
    ".obb",
    ".docx",
    ".xlsx",
    ".pptx",
    ".epub",
    ".odt",
    ".ods",
    ".odp",
    ".pages",
    ".numbers",
    ".key",
    ".dmg",
    ".pkg",
    ".mpkg",
}

_SEVEN_ZIP_SPLIT_RE = re.compile(
    r"^(?P<stem>.+\.7z)\.(?P<index>\d{3,})(?P<suffix>.*)$",
    re.IGNORECASE,
)
_ZIP_SPLIT_RE = re.compile(
    r"^(?P<stem>.+\.zip)\.(?P<index>\d{3,})(?P<suffix>.*)$",
    re.IGNORECASE,
)
_RAR_PART_RE = re.compile(r"^(?P<stem>.+)\.part(?P<index>\d+)\.rar$", re.IGNORECASE)
_RAR_OLD_RE = re.compile(r"^(?P<stem>.+)\.r(?P<index>\d{2,})$", re.IGNORECASE)
_GENERIC_SPLIT_RE = re.compile(r"^(?P<stem>.+)\.(?P<index>\d{3,})$", re.IGNORECASE)


@dataclass(frozen=True)
class Archive:
    kind: str
    primary: Path
    parts: tuple[Path, ...]
    sfx: bool = False
    split: bool = False

    @property
    def label(self) -> str:
        return self.primary.name


def is_metadata_file(path: Path) -> bool:
    return path.name in _METADATA_NAMES or path.name.startswith("._")


def is_excluded_artifact(path: Path) -> bool:
    return path.suffix.lower() in _FINAL_ARTIFACT_SUFFIXES


def is_meaningful_file(path: Path) -> bool:
    return not is_metadata_file(path)


def _read_head(path: Path, length: int = 16) -> bytes:
    try:
        with path.open("rb") as handle:
            return handle.read(length)
    except OSError:
        return b""


def _is_zipfile(path: Path) -> bool:
    try:
        return zipfile.is_zipfile(path)
    except OSError:
        return False


def _find_magic(data: bytes) -> str | None:
    found: list[tuple[int, str]] = []
    for magic, kind in (
        (RAR4_MAGIC, "rar"),
        (RAR5_MAGIC, "rar"),
        (SEVEN_ZIP_MAGIC, "7z"),
    ):
        offset = data.find(magic)
        if offset >= 0:
            found.append((offset, kind))
    if not found:
        return None
    found.sort(key=lambda item: item[0])
    return found[0][1]


def _detect_embedded_archive(path: Path) -> str | None:
    """Look for an archive signature hidden inside a wrapper/media file."""
    try:
        with path.open("rb") as handle:
            data = handle.read(_EMBEDDED_SCAN_LIMIT)
    except OSError:
        return None
    return _find_magic(data)


def _looks_executable(head: bytes) -> bool:
    return any(head.startswith(magic) for magic in EXECUTABLE_MAGICS)


def _is_bzip2_header(head: bytes) -> bool:
    return len(head) >= 4 and head.startswith(BZIP2_MAGIC) and head[3:4] in b"123456789"


def _kind_by_header(path: Path) -> str | None:
    head = _read_head(path)
    if head.startswith(SEVEN_ZIP_MAGIC):
        return "7z"
    if head.startswith(RAR4_MAGIC) or head.startswith(RAR5_MAGIC):
        return "rar"
    if any(head.startswith(magic) for magic in ZIP_MAGICS):
        return "zip"
    return None


def detect_file(path: Path, *, allow_embedded: bool = False) -> Archive | None:
    """Detect one archive file.

    Standard archive headers are always recognized. Embedded ZIP files and
    PE self-extracting archives are recognized only when allow_embedded is
    true, which is the safer mode for the contents of an already extracted
    game/folder.
    """
    if is_metadata_file(path) or is_excluded_artifact(path):
        return None
    if not path.is_file():
        return None

    head = _read_head(path)
    if head.startswith(SEVEN_ZIP_MAGIC):
        return Archive("7z", path, (path,))
    if head.startswith(RAR4_MAGIC) or head.startswith(RAR5_MAGIC):
        return Archive("rar", path, (path,))
    if _is_bzip2_header(head):
        return Archive("bz2", path, (path,))
    if head.startswith(LZ4_MAGIC):
        return Archive("lz4", path, (path,))
    if any(head.startswith(magic) for magic in ZIP_MAGICS):
        if _is_zipfile(path):
            return Archive("zip", path, (path,))
        return None

    if not allow_embedded:
        return None

    if _is_zipfile(path):
        return Archive("zip", path, (path,))

    kind = _detect_embedded_archive(path)
    if kind:
        return Archive(kind, path, (path,), sfx=_looks_executable(head))

    return None


def _make_volume_archive(
    kind: str,
    entries: list[tuple[int, Path]],
    *,
    primary: Path | None = None,
) -> Archive:
    entries.sort(key=lambda item: (item[0], item[1].name))
    parts = tuple(path for _, path in entries)
    if primary is None:
        primary = parts[0]
    return Archive(kind, primary, parts=tuple(dict.fromkeys((primary, *parts))), split=True)


def group_volumes_in_directory(files: Sequence[Path]) -> tuple[list[Archive], set[Path]]:
    """Group split archive parts that live in one directory."""
    by_name_folded = {path.name.casefold(): path for path in files}
    consumed: set[Path] = set()
    archives: list[Archive] = []

    # Old RAR naming: foo.rar + foo.r00 + foo.r01 ...
    old_groups: dict[str, list[tuple[int, Path]]] = {}
    for path in files:
        match = _RAR_OLD_RE.match(path.name)
        if match:
            key = match.group("stem").casefold()
            old_groups.setdefault(key, []).append((int(match.group("index")), path))
    for key, entries in sorted(old_groups.items()):
        base = by_name_folded.get(f"{key}.rar")
        if base is None:
            continue
        group_paths = [base, *(path for _, path in entries)]
        if any(path in consumed for path in group_paths):
            continue
        group_entries = sorted([(0, base), *entries], key=lambda item: (item[0], item[1].name))
        primary = group_entries[0][1]
        archive = Archive("rar", primary, parts=tuple(path for _, path in group_entries), split=True)
        archives.append(archive)
        consumed.update(group_paths)

    # RAR5 naming: foo.part1.rar, foo.part2.rar, ...
    rar_five: dict[str, list[tuple[int, Path]]] = {}
    for path in files:
        if path in consumed:
            continue
        match = _RAR_PART_RE.match(path.name)
        if match:
            rar_five.setdefault(match.group("stem").casefold(), []).append(
                (int(match.group("index")), path)
            )
    for entries in sorted(rar_five.values(), key=lambda group: min(group)[1].name.casefold()):
        archive = _make_volume_archive("rar", entries)
        archives.append(archive)
        consumed.update(archive.parts)

    # 7-Zip / ZIP splits: foo.7z.001, foo.zip.001, ...
    for regex, kind in (
        (_SEVEN_ZIP_SPLIT_RE, "7z"),
        (_ZIP_SPLIT_RE, "zip"),
    ):
        groups: dict[str, list[tuple[int, Path]]] = {}
        for path in files:
            if path in consumed:
                continue
            match = regex.match(path.name)
            if match:
                # Some packs append a note to the first volume only, e.g.
                # payload.7z.001删除中文, while the rest remain payload.7z.002.
                if match.group("suffix") and int(match.group("index")) != 1:
                    continue
                groups.setdefault(match.group("stem").casefold(), []).append(
                    (int(match.group("index")), path)
                )
        for entries in sorted(groups.values(), key=lambda group: min(group)[1].name.casefold()):
            archive = _make_volume_archive(kind, entries)
            archives.append(archive)
            consumed.update(archive.parts)

    # Generic splits with an archive header in the first part.
    generic: dict[str, list[tuple[int, Path]]] = {}
    for path in files:
        if path in consumed:
            continue
        match = _GENERIC_SPLIT_RE.match(path.name)
        if match:
            generic.setdefault(match.group("stem").casefold(), []).append(
                (int(match.group("index")), path)
            )
    for entries in sorted(generic.values(), key=lambda group: min(group)[1].name.casefold()):
        entries.sort(key=lambda item: (item[0], item[1].name))
        kind = _kind_by_header(entries[0][1])
        if kind is None:
            continue
        archive = _make_volume_archive(kind, entries)
        archives.append(archive)
        consumed.update(archive.parts)

    archives.sort(key=lambda archive: archive.primary.name.casefold())
    return archives, consumed


def _split_volume_details(path: Path) -> tuple[str, str, int] | None:
    """Return (kind, stem, index) for a 7z/ZIP split part name."""
    for kind, regex in (("7z", _SEVEN_ZIP_SPLIT_RE), ("zip", _ZIP_SPLIT_RE)):
        match = regex.match(path.name)
        if match is None:
            continue
        index = int(match.group("index"))
        if match.group("suffix") and index != 1:
            continue
        return kind, match.group("stem").casefold(), index
    return None


def _merge_cross_directory_split_archives(archives: list[Archive]) -> list[Archive]:
    """Combine 7z/ZIP split groups whose parts live in different directories."""
    groups: dict[tuple[str, str], list[Archive]] = {}
    for archive in archives:
        if not archive.split or archive.kind not in ("7z", "zip"):
            continue
        details = [_split_volume_details(part) for part in archive.parts]
        if any(detail is None for detail in details):
            continue
        kinds = {detail[0] for detail in details if detail is not None}
        stems = {detail[1] for detail in details if detail is not None}
        if len(kinds) != 1 or len(stems) != 1:
            continue
        key = (next(iter(kinds)), next(iter(stems)))
        groups.setdefault(key, []).append(archive)

    merged: dict[tuple[str, str], list[tuple[int, Path]]] = {}
    for key, group in groups.items():
        if len(group) < 2:
            continue
        entries: list[tuple[int, Path]] = []
        seen_indices: set[int] = set()
        parents: set[Path] = set()
        valid = True
        for archive in group:
            for part in archive.parts:
                detail = _split_volume_details(part)
                if detail is None:
                    valid = False
                    break
                index = detail[2]
                if index in seen_indices:
                    valid = False
                    break
                seen_indices.add(index)
                entries.append((index, part))
                parents.add(part.parent)
            if not valid:
                break
        if valid and len(parents) > 1:
            merged[key] = entries

    if not merged:
        return archives

    result: list[Archive] = []
    emitted: set[tuple[str, str]] = set()
    for archive in archives:
        detail = (
            _split_volume_details(archive.primary)
            if archive.split and archive.kind in ("7z", "zip")
            else None
        )
        key = (detail[0], detail[1]) if detail is not None else None
        if key in merged:
            if key not in emitted:
                result.append(_make_volume_archive(key[0], merged[key]))
                emitted.add(key)
            continue
        result.append(archive)
    return result


def _files_by_parent(files: Iterable[Path]) -> dict[Path, list[Path]]:
    grouped: dict[Path, list[Path]] = {}
    for path in files:
        grouped.setdefault(path.parent, []).append(path)
    return grouped


def detect_containers(files: Sequence[Path], *, allow_embedded: bool) -> list[Archive]:
    """Detect all container files and same-directory split-volume groups."""
    archives: list[Archive] = []
    for _, directory_files in sorted(
        _files_by_parent(files).items(), key=lambda item: str(item[0]).casefold()
    ):
        directory_files = sorted(directory_files, key=lambda path: path.name.casefold())
        volume_archives, consumed = group_volumes_in_directory(directory_files)
        archives.extend(volume_archives)
        for path in directory_files:
            if path in consumed:
                continue
            archive = detect_file(path, allow_embedded=allow_embedded)
            if archive:
                archives.append(archive)
    return _merge_cross_directory_split_archives(archives)


def detect_input_file(path: Path) -> Archive | None:
    """Detect a user-supplied file, resolving same-directory split volumes."""
    try:
        parent_files = sorted(
            (child for child in path.parent.iterdir() if child.is_file()),
            key=lambda child: child.name.casefold(),
        )
    except OSError:
        parent_files = []
    if parent_files:
        volume_archives, _ = group_volumes_in_directory(parent_files)
        for archive in volume_archives:
            if path in archive.parts:
                return archive
    return detect_file(path, allow_embedded=True)


def detect_containers_for_stage(stage: Path) -> list[Archive]:
    """Find containers in an extraction stage and handle wrapper chains.

    Unpacking continues only while the stage is wrapper-like: a single
    meaningful file, a stage made entirely of recognized archive parts, or
    an archive accompanied by a few small info/image files. Once a stage
    contains multiple final files, nested archives are treated as
    game/package assets and left untouched. This prevents both unpacking
    game executables and asking for passwords for internal files such as a
    game's encrypted ``Tool/update_7z``.
    """
    files = sorted(
        (path for path in stage.rglob("*") if path.is_file() and not is_metadata_file(path)),
        key=lambda path: str(path).casefold(),
    )
    standard = detect_containers(files, allow_embedded=False)
    covered = {part for archive in standard for part in archive.parts}
    meaningful = [path for path in files if not is_metadata_file(path)]

    wrapper_like = False
    if len(meaningful) == 1:
        wrapper_like = True
    elif meaningful and all(path in covered for path in meaningful):
        wrapper_like = True
    else:
        uncovered = [path for path in meaningful if path not in covered]
        wrapper_like = (
            bool(uncovered)
            and len(uncovered) <= _WRAPPER_COMPANION_LIMIT
            and all(
                path.suffix.lower() in _WRAPPER_COMPANION_SUFFIXES
                for path in uncovered
            )
        )

    if not wrapper_like:
        return []
    return detect_containers(files, allow_embedded=True)
