"""Job planning, recursive extraction, and final placement."""

from __future__ import annotations

import logging
import re
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Sequence

from .detect import (
    Archive,
    detect_containers,
    detect_containers_for_stage,
    detect_input_file,
)
from .extractors import ExtractionError, PasswordPrompt, extract_archive
from .passwords import PasswordVault, load_sidecar_passwords


LOGGER = logging.getLogger(__name__)


_SPLIT_APK_RE = re.compile(
    r"^(?P<stem>.+?)-(?P<index>\d+)-of-(?P<total>\d+)\.apk$",
    re.IGNORECASE,
)


class PipelineError(RuntimeError):
    pass


@dataclass
class LayerEvent:
    layer: int
    archive: str
    kind: str
    sfx: bool
    split: bool
    parts: int


@dataclass
class JobOutcome:
    source: Path
    status: str
    outputs: list[Path] = field(default_factory=list)
    existing: list[Path] = field(default_factory=list)
    error: str | None = None
    layers: list[LayerEvent] = field(default_factory=list)


@dataclass
class JobSpec:
    source: Path
    archive: Archive | None
    output_root: Path


def collect_jobs(
    paths: Sequence[Path],
    *,
    recursive: bool = False,
    output_dir: Path | None = None,
) -> list[JobSpec]:
    """Turn command-line paths into individual archive jobs."""
    jobs: list[JobSpec] = []
    seen_parts: set[frozenset[Path]] = set()
    seen_ignored: set[Path] = set()

    for original in paths:
        path = Path(original).expanduser().resolve()
        if not path.exists():
            jobs.append(JobSpec(path, None, path.parent))
            continue

        if path.is_dir():
            if recursive:
                files = sorted(
                    (child for child in path.rglob("*") if child.is_file()),
                    key=lambda child: str(child).casefold(),
                )
            else:
                files = sorted(
                    (child for child in path.iterdir() if child.is_file()),
                    key=lambda child: child.name.casefold(),
                )
            archives = detect_containers(files, allow_embedded=True)
            for archive in archives:
                key = frozenset(part.resolve() for part in archive.parts)
                if key in seen_parts:
                    continue
                seen_parts.add(key)
                root = output_dir.resolve() if output_dir else archive.primary.parent
                jobs.append(JobSpec(archive.primary, archive, root))
            continue

        archive = detect_input_file(path)
        if archive is None:
            if path not in seen_ignored:
                seen_ignored.add(path)
                jobs.append(JobSpec(path, None, output_dir.resolve() if output_dir else path.parent))
            continue

        key = frozenset(part.resolve() for part in archive.parts)
        if key in seen_parts:
            continue
        seen_parts.add(key)
        root = output_dir.resolve() if output_dir else path.parent
        jobs.append(JobSpec(path, archive, root))

    return jobs


def _conflicts(source_items: Sequence[Path], target_parent: Path) -> list[str]:
    conflicts: list[str] = []
    for source in source_items:
        target = target_parent / source.name
        if not target.exists():
            continue
        if source.is_dir() and target.is_dir():
            conflicts.extend(_conflicts(list(source.iterdir()), target))
        else:
            conflicts.append(str(target))
    return conflicts


def _merge_tree(source: Path, target: Path) -> None:
    """Move source contents into an existing target directory, merging dirs."""
    for item in list(source.iterdir()):
        destination = target / item.name
        if not destination.exists():
            shutil.move(str(item), str(destination))
        elif item.is_dir() and destination.is_dir():
            _merge_tree(item, destination)
            try:
                item.rmdir()
            except OSError:
                pass
        else:
            raise PipelineError(f"Output conflict: {destination}")


def _insert_extracted(extracted_dir: Path, parent: Path, *, stage: Path) -> None:
    """Merge an extraction result into the directory that held its archive.

    A very common wrapper shape is:
        Game/Game.7z  ->  Game/{actual payload}
    Merging the equal-named root directory avoids a useless Game/Game nesting.
    """
    top_level = list(extracted_dir.iterdir())
    source_items = top_level
    if (
        len(top_level) == 1
        and top_level[0].is_dir()
        and top_level[0].name == parent.name
        and parent != stage
    ):
        source_items = list(top_level[0].iterdir())

    conflicts = _conflicts(source_items, parent)
    if conflicts:
        preview = ", ".join(conflicts[:5])
        raise PipelineError(f"Refusing to overwrite existing extracted files: {preview}")

    for item in list(source_items):
        destination = parent / item.name
        if not destination.exists():
            shutil.move(str(item), str(destination))
        else:
            _merge_tree(item, destination)

    shutil.rmtree(extracted_dir, ignore_errors=True)


def _safe_file_size(path: Path) -> int:
    try:
        return path.stat().st_size
    except OSError:
        return 0


def _program_files(stage: Path, suffix: str) -> list[Path]:
    return [
        path
        for path in stage.rglob("*")
        if path.is_file() and path.suffix.lower() == suffix
    ]


def _main_apk(stage: Path) -> Path | None:
    """Pick the main APK: shallowest directory, then largest file."""
    candidates = _program_files(stage, ".apk")
    if not candidates:
        return None
    return min(
        candidates,
        key=lambda path: (
            len(path.parent.relative_to(stage).parts),
            -_safe_file_size(path),
            str(path).casefold(),
        ),
    )


def _main_apks(stage: Path) -> list[Path]:
    """Return the main APK plus all parts of a numbered split APK set."""
    main = _main_apk(stage)
    if main is None:
        return []
    match = _SPLIT_APK_RE.match(main.name)
    if match is None:
        return [main]
    stem = match.group("stem").casefold()
    total = match.group("total")
    selected: set[Path] = {main}
    for path in _program_files(stage, ".apk"):
        part = _SPLIT_APK_RE.match(path.name)
        if (
            part is not None
            and part.group("stem").casefold() == stem
            and part.group("total") == total
        ):
            selected.add(path)
    return sorted(selected, key=lambda path: str(path).casefold())


def _folder_payload(folder: Path) -> tuple[int, int]:
    total_size = 0
    file_count = 0
    for path in folder.rglob("*"):
        if path.is_file():
            total_size += _safe_file_size(path)
            file_count += 1
    return total_size, file_count


def _main_exe_folder(stage: Path) -> Path | None:
    """Pick the folder of the shallowest EXE; ties favor the largest payload."""
    folders = {path.parent for path in _program_files(stage, ".exe")}
    if not folders:
        return None
    minimum_depth = min(len(folder.relative_to(stage).parts) for folder in folders)
    candidates = [
        folder
        for folder in folders
        if len(folder.relative_to(stage).parts) == minimum_depth
    ]
    if len(candidates) == 1:
        return candidates[0]
    return max(
        candidates,
        key=lambda folder: (
            _folder_payload(folder),
            str(folder).casefold(),
        ),
    )


def _prune_empty_parents(folder: Path, stage: Path) -> None:
    current = folder
    while current != stage and current.is_relative_to(stage):
        try:
            current.rmdir()
        except OSError:
            break
        current = current.parent


def _move_program_item(item: Path, stage: Path) -> bool:
    if item == stage or item.parent == stage:
        return False
    target = stage / item.name
    if target.exists() or target.is_symlink():
        LOGGER.warning("主程序归位跳过，目标已存在: %s", target)
        return False
    old_parent = item.parent
    shutil.move(str(item), str(target))
    _prune_empty_parents(old_parent, stage)
    return True


def _relocate_main_programs(stage: Path) -> None:
    """Put the main APK directly and the main EXE's whole folder at stage root."""
    apks = _main_apks(stage)
    exe_folder = _main_exe_folder(stage)
    for apk in apks:
        if _move_program_item(apk, stage):
            LOGGER.info("已把主 APK 放到压缩包所在目录: %s", stage / apk.name)
    if exe_folder is not None and exe_folder.exists():
        if _move_program_item(exe_folder, stage):
            LOGGER.info(
                "已把主程序文件夹放到压缩包所在目录: %s",
                stage / exe_folder.name,
            )


class Unpacker:
    def __init__(
        self,
        *,
        vault: PasswordVault,
        prompt: PasswordPrompt | None = None,
        output_dir: Path | None = None,
        recursive: bool = False,
        max_depth: int = 10,
        keep_workdir: bool = False,
    ) -> None:
        self.vault = vault
        self.prompt = prompt
        self.output_dir = output_dir.resolve() if output_dir else None
        self.recursive = recursive
        self.max_depth = max_depth
        self.keep_workdir = keep_workdir

    def run(self, paths: Sequence[Path]) -> list[JobOutcome]:
        if self.output_dir:
            self.output_dir.mkdir(parents=True, exist_ok=True)
        jobs = collect_jobs(
            paths,
            recursive=self.recursive,
            output_dir=self.output_dir,
        )
        outcomes: list[JobOutcome] = []
        for job in jobs:
            outcomes.append(self._run_job(job))
        return outcomes

    def _run_job(self, job: JobSpec) -> JobOutcome:
        if job.archive is None:
            message = "Not a recognized archive"
            if not job.source.exists():
                message = f"Path does not exist: {job.source}"
            return JobOutcome(source=job.source, status="ignored", error=message)

        archive = job.archive
        workdir = Path(tempfile.mkdtemp(prefix="dlunpack-", dir="/tmp"))
        layers: list[LayerEvent] = []
        stage: Path | None = None
        failed = False
        try:
            source_label = job.source.name
            sidecar_passwords = load_sidecar_passwords(job.source.parent)
            if sidecar_passwords:
                for password in sidecar_passwords:
                    self.vault.add(password, front=True)
                LOGGER.info("发现同目录密码提示，已加入候选。")
            LOGGER.info("开始: %s", job.source)
            LOGGER.info("  第 1 层: %s (%s%s)", source_label, archive.kind, _flags(archive))
            stage = extract_archive(
                archive,
                workdir,
                vault=self.vault,
                prompt=self.prompt,
                label=source_label,
            )
            layers.append(_event(1, source_label, archive))

            layer = 1
            while True:
                containers = detect_containers_for_stage(stage)
                if not containers:
                    break
                layer += 1
                if layer > self.max_depth:
                    raise PipelineError(
                        f"Exceeded maximum extraction depth ({self.max_depth}) while processing {source_label}"
                    )
                for child in containers:
                    if not child.primary.exists():
                        continue
                    relative = child.primary.relative_to(stage)
                    label = f"{source_label} :: {relative}"
                    LOGGER.info(
                        "  第 %s 层: %s (%s%s)",
                        layer,
                        relative,
                        child.kind,
                        _flags(child),
                    )
                    extracted = extract_archive(
                        child,
                        workdir,
                        vault=self.vault,
                        prompt=self.prompt,
                        label=label,
                    )
                    parent = child.primary.parent
                    _insert_extracted(extracted, parent, stage=stage)
                    for part in child.parts:
                        part.unlink(missing_ok=True)
                    layers.append(_event(layer, str(relative), child))

            _relocate_main_programs(stage)
            outputs, existing = self._move_final(stage, job.output_root)
            if outputs and existing:
                status = "partial"
            elif existing:
                status = "exists"
            elif outputs:
                status = "success"
            else:
                status = "empty"
            return JobOutcome(
                source=job.source,
                status=status,
                outputs=outputs,
                existing=existing,
                layers=layers,
            )
        except ExtractionError as exc:
            failed = True
            LOGGER.error("失败: %s: %s", job.source, exc)
            return JobOutcome(
                source=job.source,
                status="failed",
                error=str(exc),
                layers=layers,
            )
        except (PipelineError, OSError) as exc:
            failed = True
            LOGGER.error("失败: %s: %s", job.source, exc)
            return JobOutcome(
                source=job.source,
                status="failed",
                error=str(exc),
                layers=layers,
            )
        except Exception as exc:  # defensive: keep the batch going
            failed = True
            LOGGER.exception("失败: %s: %s", job.source, exc)
            return JobOutcome(
                source=job.source,
                status="failed",
                error=f"{type(exc).__name__}: {exc}",
                layers=layers,
            )
        finally:
            if failed and self.keep_workdir:
                LOGGER.warning("保留工作目录: %s", workdir)
            else:
                shutil.rmtree(workdir, ignore_errors=True)

    def _move_final(self, stage: Path, output_root: Path) -> tuple[list[Path], list[Path]]:
        output_root.mkdir(parents=True, exist_ok=True)
        moved: list[Path] = []
        existing: list[Path] = []
        for item in sorted(stage.iterdir(), key=lambda child: child.name.casefold()):
            target = output_root / item.name
            if target.exists():
                existing.append(target)
                continue
            shutil.move(str(item), str(target))
            moved.append(target)
        return moved, existing


def _flags(archive: Archive) -> str:
    flags = []
    if archive.sfx:
        flags.append("SFX")
    if archive.split:
        flags.append("split")
    return f", {', '.join(flags)}" if flags else ""


def _event(layer: int, label: str, archive: Archive) -> LayerEvent:
    return LayerEvent(
        layer=layer,
        archive=label,
        kind=archive.kind,
        sfx=archive.sfx,
        split=archive.split,
        parts=len(archive.parts),
    )
