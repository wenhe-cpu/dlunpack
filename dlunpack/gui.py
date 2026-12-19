"""Persistent Tkinter desktop UI for dlunpack."""

from __future__ import annotations

import argparse
import itertools
import logging
import os
import queue
import re
import sys
import threading
import tkinter as tk
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from .compress import CompressionError, zip_folder
from .detect import detect_input_file, is_excluded_artifact
from .passwords import (
    FilePasswordStore,
    PasswordStoreError,
    PasswordVault,
    default_password_store_path,
)
from .pipeline import JobOutcome, Unpacker
from .settings import LastFolderStore, default_settings_path
from .tools import PROJECT_ROOT


LOGGER = logging.getLogger(__name__)

# Dark palette inspired by the zip-list UI shown by the user.
BG = "#15191f"
PANEL = "#20252d"
PANEL_ALT = "#272d36"
BORDER = "#333b46"
FG = "#e8edf2"
MUTED = "#98a3ae"
ACCENT = "#4ea66d"
ACCENT_ACTIVE = "#62bf82"
ACCENT_DISABLED = "#304638"
SELECTED_BG = "#3d5875"
ERROR_TEXT = "#ff9a9a"
WARNING_TEXT = "#e8c270"


def _initial_dialog_directory(memory: LastFolderStore) -> str | None:
    folder = memory.last_folder
    if folder is None:
        downloads = Path.home() / "Downloads"
        folder = downloads if downloads.is_dir() else Path.home()
    return str(folder) if folder.is_dir() else None


def format_size(size: int) -> str:
    if size < 1024:
        return f"{size} B"
    value = float(size)
    for unit in ("KB", "MB", "GB", "TB"):
        value /= 1024.0
        if value < 1024.0 or unit == "TB":
            return f"{value:.1f} {unit}"
    return f"{size} B"


def describe_path(path: Path) -> tuple[str, str]:
    """Return (type label, size label) for a queued path."""
    if path.is_dir():
        return "文件夹", "—"
    try:
        size_text = format_size(path.stat().st_size)
    except OSError:
        size_text = "—"

    if is_excluded_artifact(path):
        return "成品包", size_text

    try:
        archive = detect_input_file(path)
    except Exception:
        archive = None
    if archive is None:
        return "未识别", size_text

    labels = {"zip": "ZIP", "7z": "7z", "rar": "RAR"}
    label = labels.get(archive.kind, archive.kind.upper())
    if archive.sfx:
        label += " SFX"
    if archive.split:
        label += " 分卷"
    return label, size_text


def summarize_outcomes(
    outcomes: Sequence[JobOutcome],
) -> tuple[str, str, str | None]:
    """Map pipeline outcomes for one queue row into a UI state."""
    if not outcomes:
        return "ignored", "未发现可解压内容", None

    failures = [outcome for outcome in outcomes if outcome.status == "failed"]
    successes = [
        outcome
        for outcome in outcomes
        if outcome.status in {"success", "empty", "partial"}
    ]
    existing = [outcome for outcome in outcomes if outcome.status == "exists"]

    if failures:
        error_text = "；".join(
            f"{outcome.source.name}: {outcome.error}"
            for outcome in failures
            if outcome.error
        ) or None
        if len(outcomes) == 1:
            return "failed", "失败", error_text
        if successes or existing:
            return "failed", f"部分失败（{len(failures)} 个失败）", error_text
        return "failed", f"失败（{len(failures)} 个）", error_text

    if len(outcomes) == 1:
        outcome = outcomes[0]
        if outcome.status == "success":
            return "done", "完成", None
        if outcome.status == "empty":
            return "done", "完成（无输出）", None
        if outcome.status == "partial":
            return "done", "部分完成（部分目标已存在）", None
        if outcome.status == "exists":
            return "exists", "跳过（已存在）", None
        return "ignored", "未发现可解压内容", outcome.error

    if successes:
        if existing:
            return (
                "done",
                f"完成（{len(successes)} 个成功，{len(existing)} 个已存在）",
                None,
            )
        return "done", f"完成（{len(successes)} 个）", None

    if existing:
        return "exists", f"跳过（{len(existing)} 个已存在）", None

    return "ignored", "未发现可解压内容", None


class QueueLogHandler(logging.Handler):
    def __init__(self, events: queue.Queue) -> None:
        super().__init__()
        self.events = events
        self.setFormatter(logging.Formatter("%(message)s"))

    def emit(self, record: logging.LogRecord) -> None:
        try:
            self.events.put(("log", self.format(record), record.levelno))
        except Exception:
            self.handleError(record)


@dataclass
class PromptRequest:
    label: str
    event: threading.Event
    answer: str | None = None


@dataclass
class QueueItem:
    id: int
    path: Path
    kind_text: str
    size_text: str
    state: str = "pending"
    status_text: str = "待解压"


@dataclass
class CompressionItem:
    id: int
    path: Path
    state: str = "pending"
    status_text: str = "待压缩"


class PasswordDialog(tk.Toplevel):
    def __init__(self, parent: tk.Misc, label: str) -> None:
        super().__init__(parent)
        self.title("需要密码")
        self.configure(bg=BG)
        self.resizable(False, False)
        self.transient(parent)
        self.result: str | None = None

        body = tk.Frame(self, bg=BG, padx=22, pady=18)
        body.pack(fill="both", expand=True)
        tk.Label(
            body,
            text="这个压缩层需要密码",
            bg=BG,
            fg=FG,
            font=("PingFang SC", 15, "bold"),
        ).pack(anchor="w")
        tk.Label(
            body,
            text=label,
            bg=BG,
            fg=MUTED,
            font=("PingFang SC", 12),
            justify="left",
            wraplength=520,
        ).pack(anchor="w", pady=(6, 14))
        self.entry = tk.Entry(
            body,
            show="*",
            width=44,
            bg=PANEL_ALT,
            fg=FG,
            insertbackground=FG,
            relief="flat",
            highlightthickness=1,
            highlightbackground=BORDER,
            highlightcolor=ACCENT,
            font=("PingFang SC", 14),
        )
        self.entry.pack(fill="x", ipady=7)
        tk.Label(
            body,
            text="密码正确后会自动记住，下次优先尝试。",
            bg=BG,
            fg=MUTED,
            font=("PingFang SC", 11),
        ).pack(anchor="w", pady=(8, 14))
        buttons = tk.Frame(body, bg=BG)
        buttons.pack(fill="x")
        ttk.Button(
            buttons,
            text="取消",
            style="Secondary.TButton",
            command=self._cancel,
        ).pack(side="right")
        ttk.Button(
            buttons,
            text="确定",
            style="Primary.TButton",
            command=self._ok,
        ).pack(side="right", padx=(0, 8))

        self.bind("<Return>", lambda _event: self._ok())
        self.bind("<Escape>", lambda _event: self._cancel())
        self.protocol("WM_DELETE_WINDOW", self._cancel)
        self.update_idletasks()
        self._center(parent)
        self.grab_set()
        self.entry.focus_force()

    def _center(self, parent: tk.Misc) -> None:
        try:
            px = parent.winfo_rootx()
            py = parent.winfo_rooty()
            pw = max(parent.winfo_width(), 1)
            ph = max(parent.winfo_height(), 1)
        except tk.TclError:
            px = py = 0
            pw = ph = 1
        width = self.winfo_reqwidth()
        height = self.winfo_reqheight()
        x = px + max(0, (pw - width) // 2)
        y = py + max(0, (ph - height) // 2)
        self.geometry(f"+{x}+{y}")

    def _ok(self) -> None:
        self.result = self.entry.get() or None
        self.destroy()

    def _cancel(self) -> None:
        self.result = None
        self.destroy()


class PasswordEditorDialog(tk.Toplevel):
    def __init__(
        self,
        parent: tk.Misc,
        *,
        title: str,
        initial: str = "",
    ) -> None:
        super().__init__(parent)
        self.title(title)
        self.configure(bg=BG)
        self.resizable(False, False)
        self.transient(parent)
        self.result: str | None = None
        body = tk.Frame(self, bg=BG, padx=22, pady=18)
        body.pack(fill="both", expand=True)
        tk.Label(
            body,
            text=title,
            bg=BG,
            fg=FG,
            font=("PingFang SC", 15, "bold"),
        ).pack(anchor="w")
        tk.Label(
            body,
            text="密码内容：",
            bg=BG,
            fg=MUTED,
            font=("PingFang SC", 12),
        ).pack(anchor="w", pady=(10, 5))
        self.entry = tk.Entry(
            body,
            width=46,
            bg=PANEL_ALT,
            fg=FG,
            insertbackground=FG,
            relief="flat",
            highlightthickness=1,
            highlightbackground=BORDER,
            highlightcolor=ACCENT,
            font=("Menlo", 13),
        )
        self.entry.pack(fill="x", ipady=7)
        self.entry.insert(0, initial)
        self.entry.selection_range(0, "end")
        buttons = tk.Frame(body, bg=BG)
        buttons.pack(fill="x", pady=(16, 0))
        ttk.Button(
            buttons,
            text="取消",
            style="Secondary.TButton",
            command=self._cancel,
        ).pack(side="right")
        ttk.Button(
            buttons,
            text="保存",
            style="Primary.TButton",
            command=self._ok,
        ).pack(side="right", padx=(0, 8))
        self.bind("<Return>", lambda _event: self._ok())
        self.bind("<Escape>", lambda _event: self._cancel())
        self.protocol("WM_DELETE_WINDOW", self._cancel)
        self.update_idletasks()
        self._center(parent)
        self.entry.focus_force()

    def _center(self, parent: tk.Misc) -> None:
        try:
            px = parent.winfo_rootx()
            py = parent.winfo_rooty()
            pw = max(parent.winfo_width(), 1)
            ph = max(parent.winfo_height(), 1)
        except tk.TclError:
            px = py = 0
            pw = ph = 1
        width = self.winfo_reqwidth()
        height = self.winfo_reqheight()
        self.geometry(
            f"+{px + max(0, (pw - width) // 2)}+{py + max(0, (ph - height) // 2)}"
        )

    def _ok(self) -> None:
        self.result = self.entry.get()
        self.destroy()

    def _cancel(self) -> None:
        self.result = None
        self.destroy()


class PasswordManagerDialog(tk.Toplevel):
    def __init__(
        self,
        parent: tk.Misc,
        store: FilePasswordStore,
        passwords: Sequence[str],
    ) -> None:
        super().__init__(parent)
        self.store = store
        self.passwords = list(passwords)
        self.changed = False
        self.title("密码记录")
        self.configure(bg=BG)
        self.geometry("760x540")
        self.minsize(560, 380)
        self.transient(parent)

        main = tk.Frame(self, bg=BG, padx=18, pady=16)
        main.pack(fill="both", expand=True)
        main.columnconfigure(0, weight=1)
        main.rowconfigure(2, weight=1)

        tk.Label(
            main,
            text="保存的解压密码",
            bg=BG,
            fg=FG,
            font=("PingFang SC", 20, "bold"),
        ).grid(row=0, column=0, sticky="w")
        tk.Label(
            main,
            text="解压时按列表从上到下自动尝试；双击可编辑，支持多选删除；成功的新密码会自动加入。",
            bg=BG,
            fg=MUTED,
            font=("PingFang SC", 11),
        ).grid(row=1, column=0, sticky="nw", pady=(4, 10))

        list_frame = tk.Frame(
            main,
            bg=PANEL,
            highlightthickness=1,
            highlightbackground=BORDER,
        )
        list_frame.grid(row=2, column=0, sticky="nsew")
        list_frame.rowconfigure(0, weight=1)
        list_frame.columnconfigure(0, weight=1)
        self.listbox = tk.Listbox(
            list_frame,
            bg=PANEL,
            fg=FG,
            selectbackground=SELECTED_BG,
            selectforeground="#ffffff",
            activestyle="none",
            exportselection=False,
            selectmode=tk.EXTENDED,
            font=("Menlo", 13),
            relief="flat",
            borderwidth=0,
            highlightthickness=0,
        )
        self.listbox.grid(row=0, column=0, sticky="nsew", padx=6, pady=6)
        scrollbar = ttk.Scrollbar(
            list_frame, orient="vertical", command=self.listbox.yview
        )
        scrollbar.grid(row=0, column=1, sticky="ns")
        self.listbox.configure(yscrollcommand=scrollbar.set)
        self.listbox.bind("<<ListboxSelect>>", lambda _event: self._refresh_buttons())
        self.listbox.bind("<Double-Button-1>", lambda _event: self._on_edit())
        self.listbox.bind("<Delete>", lambda _event: self._on_delete())
        self.listbox.bind("<BackSpace>", lambda _event: self._on_delete())
        self.listbox.bind("<Command-a>", lambda _event: self._select_all())

        buttons = tk.Frame(main, bg=BG)
        buttons.grid(row=3, column=0, sticky="ew", pady=(12, 0))
        self.close_button = ttk.Button(
            buttons,
            text="关闭",
            style="Secondary.TButton",
            command=self._on_close,
        )
        self.close_button.pack(side="right")
        self.delete_button = ttk.Button(
            buttons,
            text="删除选中",
            style="Secondary.TButton",
            command=self._on_delete,
        )
        self.delete_button.pack(side="right", padx=(0, 8))
        self.edit_button = ttk.Button(
            buttons,
            text="编辑选中",
            style="Secondary.TButton",
            command=self._on_edit,
        )
        self.edit_button.pack(side="right", padx=(0, 8))
        self.add_button = ttk.Button(
            buttons,
            text="添加密码",
            style="Secondary.TButton",
            command=self._on_add,
        )
        self.add_button.pack(side="right", padx=(0, 8))
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.bind("<Escape>", lambda _event: self._on_close())
        self._refresh_list()
        self.update_idletasks()
        self._center(parent)

    def _center(self, parent: tk.Misc) -> None:
        try:
            px = parent.winfo_rootx()
            py = parent.winfo_rooty()
            pw = max(parent.winfo_width(), 1)
            ph = max(parent.winfo_height(), 1)
        except tk.TclError:
            px = py = 0
            pw = ph = 1
        width = min(760, max(560, pw - 80))
        height = min(540, max(380, ph - 80))
        x = px + max(0, (pw - width) // 2)
        y = py + max(0, (ph - height) // 2)
        self.geometry(f"{width}x{height}+{x}+{y}")

    def _refresh_list(self, selected: Sequence[int] = ()) -> None:
        self.listbox.delete(0, "end")
        for password in self.passwords:
            self.listbox.insert("end", password)
        self.listbox.selection_clear(0, "end")
        for index in selected:
            if 0 <= index < len(self.passwords):
                self.listbox.selection_set(index)
        self._refresh_buttons()

    def _refresh_buttons(self) -> None:
        selected = self.listbox.curselection()
        self.edit_button.configure(state="normal" if len(selected) == 1 else "disabled")
        self.delete_button.configure(state="normal" if selected else "disabled")

    def _select_all(self) -> None:
        self.listbox.selection_set(0, "end")
        self._refresh_buttons()

    def _persist(self, passwords: Sequence[str]) -> bool:
        new_list = list(passwords)
        try:
            self.store.replace(new_list)
        except PasswordStoreError as exc:
            messagebox.showerror(
                "密码记录",
                f"无法写入密码记录：{exc}",
                parent=self,
            )
            return False
        self.passwords = new_list
        self.changed = True
        return True

    def add_password(self, value: str) -> bool:
        if not value or value in self.passwords:
            return False
        if not self._persist([value, *self.passwords]):
            return False
        self._refresh_list([0])
        return True

    def update_password(self, index: int, value: str) -> bool:
        if not value or not 0 <= index < len(self.passwords):
            return False
        if value == self.passwords[index]:
            return True
        if value in self.passwords:
            return False
        updated = list(self.passwords)
        updated[index] = value
        if not self._persist(updated):
            return False
        self._refresh_list([index])
        return True

    def delete_indices(self, indices: Sequence[int]) -> bool:
        remove = {
            index
            for index in indices
            if isinstance(index, int) and 0 <= index < len(self.passwords)
        }
        if not remove:
            return False
        remaining = [
            password
            for index, password in enumerate(self.passwords)
            if index not in remove
        ]
        if not self._persist(remaining):
            return False
        self._refresh_list()
        return True

    def _on_add(self) -> None:
        editor = PasswordEditorDialog(self, title="添加密码")
        editor.grab_set()
        self.wait_window(editor)
        self.grab_set()
        if editor.result is None:
            return
        if not self.add_password(editor.result):
            messagebox.showwarning(
                "添加密码",
                "密码为空，或者已经存在。",
                parent=self,
            )

    def _on_edit(self) -> None:
        selected = self.listbox.curselection()
        if len(selected) != 1:
            return
        index = selected[0]
        editor = PasswordEditorDialog(
            self,
            title="编辑密码",
            initial=self.passwords[index],
        )
        editor.grab_set()
        self.wait_window(editor)
        self.grab_set()
        if editor.result is None:
            return
        if not self.update_password(index, editor.result):
            messagebox.showwarning(
                "编辑密码",
                "密码为空，或者与另一条密码重复。",
                parent=self,
            )

    def _on_delete(self) -> None:
        selected = list(self.listbox.curselection())
        if not selected:
            return
        if not messagebox.askyesno(
            "删除密码",
            f"删除选中的 {len(selected)} 个密码记录？",
            parent=self,
        ):
            return
        self.delete_indices(selected)

    def _on_close(self) -> None:
        self.destroy()


class CompressionDialog(tk.Toplevel):
    def __init__(
        self,
        parent: tk.Misc,
        *,
        directory_memory: LastFolderStore | None = None,
    ) -> None:
        super().__init__(parent)
        self.parent = parent
        self.directory_memory = directory_memory or LastFolderStore(
            default_settings_path()
        )
        self.title("分别压缩文件夹")
        self.configure(bg=BG)
        self.transient(parent)
        self.events: queue.Queue[tuple] = queue.Queue()
        self.items: dict[int, CompressionItem] = {}
        self.order: list[int] = []
        self.path_index: dict[Path, int] = {}
        self._id_counter = itertools.count(1)
        self.busy = False
        self.worker: threading.Thread | None = None
        self.current_item_id: int | None = None
        self.completed_count = 0
        self.total_count = 0
        self.run_successes = 0
        self.run_failures = 0
        self.run_skips = 0
        self.overwrite_var = tk.BooleanVar(value=False)
        self._build_ui()
        self._configure_window()
        self._append_log("选择文件夹后点击“分别压缩”。")
        self._refresh_controls()
        self.after(80, self._poll_events)
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.update_idletasks()

    def _build_ui(self) -> None:
        main = tk.Frame(self, bg=BG, padx=18, pady=16)
        main.pack(fill="both", expand=True)
        main.columnconfigure(0, weight=1)
        main.rowconfigure(2, weight=3)
        main.rowconfigure(4, weight=2)

        header = tk.Frame(main, bg=BG)
        header.grid(row=0, column=0, sticky="ew")
        tk.Label(
            header,
            text="分别压缩文件夹",
            bg=BG,
            fg=FG,
            font=("PingFang SC", 22, "bold"),
        ).pack(side="left")
        tk.Label(
            header,
            text="每个文件夹单独生成同名 zip · 不加密",
            bg=BG,
            fg=MUTED,
            font=("PingFang SC", 12),
        ).pack(side="left", padx=(14, 0), pady=(8, 0))

        toolbar = tk.Frame(main, bg=BG)
        toolbar.grid(row=1, column=0, sticky="ew", pady=(12, 10))
        self.add_folder_button = ttk.Button(
            toolbar,
            text="添加文件夹",
            style="Secondary.TButton",
            command=self._choose_folder,
        )
        self.add_folder_button.pack(side="left")
        self.add_children_button = ttk.Button(
            toolbar,
            text="批量添加子文件夹",
            style="Secondary.TButton",
            command=self._choose_child_folders,
        )
        self.add_children_button.pack(side="left", padx=(8, 0))
        self.remove_button = ttk.Button(
            toolbar,
            text="从列表移除",
            style="Secondary.TButton",
            command=self._remove_selected,
        )
        self.remove_button.pack(side="left", padx=(8, 0))
        self.clear_button = ttk.Button(
            toolbar,
            text="清空列表",
            style="Secondary.TButton",
            command=self._clear_list,
        )
        self.clear_button.pack(side="left", padx=(8, 0))
        self.overwrite_check = ttk.Checkbutton(
            toolbar,
            text="覆盖已有 zip（重压全部）",
            variable=self.overwrite_var,
            command=self._refresh_controls,
            style="Dark.TCheckbutton",
        )
        self.overwrite_check.pack(side="right")

        list_frame = tk.Frame(
            main,
            bg=PANEL,
            highlightthickness=1,
            highlightbackground=BORDER,
        )
        list_frame.grid(row=2, column=0, sticky="nsew")
        list_frame.rowconfigure(0, weight=1)
        list_frame.columnconfigure(0, weight=1)
        columns = ("name", "path", "status")
        self.tree = ttk.Treeview(
            list_frame,
            columns=columns,
            show="headings",
            selectmode="extended",
        )
        self.tree.heading("name", text="文件夹")
        self.tree.heading("path", text="路径")
        self.tree.heading("status", text="状态")
        self.tree.column("name", width=210, minwidth=130, stretch=False, anchor="w")
        self.tree.column("path", width=500, minwidth=240, stretch=True, anchor="w")
        self.tree.column("status", width=170, minwidth=120, stretch=False, anchor="w")
        self.tree.grid(row=0, column=0, sticky="nsew")
        vertical = ttk.Scrollbar(
            list_frame, orient="vertical", command=self.tree.yview
        )
        vertical.grid(row=0, column=1, sticky="ns")
        horizontal = ttk.Scrollbar(
            list_frame, orient="horizontal", command=self.tree.xview
        )
        horizontal.grid(row=1, column=0, sticky="ew")
        self.tree.configure(
            yscrollcommand=vertical.set,
            xscrollcommand=horizontal.set,
        )
        self.tree.tag_configure("pending", background=PANEL, foreground=FG)
        self.tree.tag_configure(
            "running", background="#3c3320", foreground=WARNING_TEXT
        )
        self.tree.tag_configure("done", background="#1e3527", foreground="#dff5e6")
        self.tree.tag_configure("exists", background="#253140", foreground="#dbe8f6")
        self.tree.tag_configure("failed", background="#3c2224", foreground=ERROR_TEXT)
        self.tree.bind("<<TreeviewSelect>>", lambda _event: self._refresh_controls())
        self.tree.bind("<Delete>", lambda _event: self._remove_selected())
        self.tree.bind("<BackSpace>", lambda _event: self._remove_selected())

        status_panel = tk.Frame(
            main,
            bg=PANEL,
            highlightthickness=1,
            highlightbackground=BORDER,
        )
        status_panel.grid(row=3, column=0, sticky="ew", pady=(12, 0))
        status_panel.columnconfigure(0, weight=1)
        status_inner = tk.Frame(status_panel, bg=PANEL, padx=14, pady=12)
        status_inner.grid(row=0, column=0, sticky="ew")
        status_inner.columnconfigure(0, weight=1)
        self.current_folder_var = tk.StringVar(value="当前文件夹：—")
        self.progress_text_var = tk.StringVar(value="压缩进度：0 / 0")
        tk.Label(
            status_inner,
            textvariable=self.current_folder_var,
            bg=PANEL,
            fg=FG,
            font=("PingFang SC", 14, "bold"),
            anchor="w",
        ).grid(row=0, column=0, sticky="ew")
        tk.Label(
            status_inner,
            textvariable=self.progress_text_var,
            bg=PANEL,
            fg=MUTED,
            font=("PingFang SC", 12, "bold"),
            anchor="w",
        ).grid(row=1, column=0, sticky="ew", pady=(6, 0))
        self.total_progress = ttk.Progressbar(
            status_inner,
            style="Total.Horizontal.TProgressbar",
            mode="determinate",
            maximum=1,
            value=0,
        )
        self.total_progress.grid(row=2, column=0, sticky="ew", pady=(6, 0))
        activity_row = tk.Frame(status_inner, bg=PANEL)
        activity_row.grid(row=3, column=0, sticky="ew", pady=(10, 0))
        self.activity_var = tk.StringVar(value="当前文件夹：空闲")
        tk.Label(
            activity_row,
            textvariable=self.activity_var,
            bg=PANEL,
            fg=MUTED,
            font=("PingFang SC", 11),
        ).pack(side="left")
        self.busy_progress = ttk.Progressbar(
            activity_row,
            style="Busy.Horizontal.TProgressbar",
            mode="indeterminate",
        )
        self.busy_progress.pack(side="left", fill="x", expand=True, padx=(10, 0))

        log_panel = tk.Frame(
            main,
            bg=PANEL,
            highlightthickness=1,
            highlightbackground=BORDER,
        )
        log_panel.grid(row=4, column=0, sticky="nsew", pady=(12, 0))
        log_panel.rowconfigure(1, weight=1)
        log_panel.columnconfigure(0, weight=1)
        tk.Label(
            log_panel,
            text="压缩日志",
            bg=PANEL,
            fg=MUTED,
            font=("PingFang SC", 11, "bold"),
            anchor="w",
        ).grid(row=0, column=0, sticky="ew", padx=12, pady=(8, 4))
        self.log_text = tk.Text(
            log_panel,
            height=5,
            bg=PANEL_ALT,
            fg=FG,
            insertbackground=FG,
            relief="flat",
            borderwidth=0,
            padx=9,
            pady=7,
            wrap="word",
            font=("Menlo", 11),
            state="disabled",
        )
        self.log_text.grid(row=1, column=0, sticky="nsew", padx=10, pady=(0, 10))
        self.log_text.tag_configure("error", foreground=ERROR_TEXT)
        self.log_text.tag_configure("warning", foreground=WARNING_TEXT)
        log_scroll = ttk.Scrollbar(
            log_panel, orient="vertical", command=self.log_text.yview
        )
        log_scroll.grid(row=1, column=1, sticky="ns")
        self.log_text.configure(yscrollcommand=log_scroll.set)

        footer = tk.Frame(main, bg=BG)
        footer.grid(row=5, column=0, sticky="ew", pady=(14, 0))
        tk.Label(
            footer,
            text="zip 放在各文件夹旁边；压缩完成后窗口保持打开。",
            bg=BG,
            fg=MUTED,
            font=("PingFang SC", 11),
        ).pack(side="left")
        self.start_button = ttk.Button(
            footer,
            text="分别压缩",
            style="Primary.TButton",
            command=self._start_compression,
        )
        self.start_button.pack(side="right")
        self.close_button = ttk.Button(
            footer,
            text="关闭",
            style="Secondary.TButton",
            command=self._on_close,
        )
        self.close_button.pack(side="right", padx=(0, 8))

    def _configure_window(self) -> None:
        screen_width = self.winfo_screenwidth()
        screen_height = self.winfo_screenheight()
        width = min(940, max(800, screen_width - 240))
        height = min(700, max(560, screen_height - 260))
        x = max(0, (screen_width - width) // 2)
        y = max(0, (screen_height - height) // 2)
        self.geometry(f"{width}x{height}+{x}+{y}")
        self.minsize(800, 560)

    def _append_log(self, message: str, levelno: int = logging.INFO) -> None:
        if not hasattr(self, "log_text"):
            return
        tag = ""
        if levelno >= logging.ERROR:
            tag = "error"
        elif levelno >= logging.WARNING:
            tag = "warning"
        self.log_text.configure(state="normal")
        self.log_text.insert("end", message.rstrip() + "\n", tag)
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def _target_ids(self) -> list[int]:
        if self.overwrite_var.get():
            return list(self.order)
        return [
            item_id
            for item_id in self.order
            if self.items[item_id].state in {"pending", "failed"}
        ]

    def _refresh_controls(self) -> None:
        if not hasattr(self, "start_button"):
            return
        if self.busy:
            for button in (
                self.add_folder_button,
                self.add_children_button,
                self.remove_button,
                self.clear_button,
                self.start_button,
                self.close_button,
            ):
                button.configure(state="disabled")
            self.overwrite_check.configure(state="disabled")
            return
        self.add_folder_button.configure(state="normal")
        self.add_children_button.configure(state="normal")
        self.remove_button.configure(
            state="normal" if self.tree.selection() else "disabled"
        )
        self.clear_button.configure(state="normal" if self.items else "disabled")
        self.start_button.configure(
            state="normal" if self._target_ids() else "disabled"
        )
        self.close_button.configure(state="normal")
        self.overwrite_check.configure(state="normal")

    def _choose_directory(self, title: str) -> Path | None:
        options = {
            "parent": self,
            "title": title,
            "mustexist": True,
        }
        initial = _initial_dialog_directory(self.directory_memory)
        if initial:
            options["initialdir"] = initial
        path = filedialog.askdirectory(**options)
        if not path:
            return None
        selection = Path(path)
        self.directory_memory.remember(selection.parent)
        return selection

    def _choose_folder(self) -> None:
        path = self._choose_directory("选择要压缩的文件夹")
        if path:
            self.add_folders([path])

    def _choose_child_folders(self) -> None:
        path = self._choose_directory("选择包含待压缩子文件夹的父文件夹")
        if path:
            self.add_child_folders(path)

    def add_child_folders(self, parent: Path) -> int:
        try:
            children = sorted(
                (
                    child
                    for child in Path(parent).expanduser().resolve().iterdir()
                    if child.is_dir() and not child.name.startswith(".")
                ),
                key=lambda child: child.name.casefold(),
            )
        except OSError as exc:
            self._append_log(f"无法读取目录：{exc}", logging.ERROR)
            return 0
        if not children:
            self._append_log("所选文件夹下没有可添加的子文件夹。", logging.WARNING)
            return 0
        return self.add_folders(children)

    def add_folders(self, folders: Sequence[Path]) -> int:
        if self.busy:
            return 0
        added = 0
        for raw_path in folders:
            path = Path(raw_path).expanduser().resolve()
            if not path.is_dir():
                self._append_log(f"跳过不是文件夹的路径：{path}", logging.WARNING)
                continue
            if path in self.path_index:
                self._append_log(f"已在列表中：{path}", logging.WARNING)
                continue
            item_id = next(self._id_counter)
            item = CompressionItem(id=item_id, path=path)
            self.items[item_id] = item
            self.order.append(item_id)
            self.path_index[path] = item_id
            self.tree.insert(
                "",
                "end",
                iid=str(item_id),
                values=(path.name, str(path), item.status_text),
                tags=(item.state,),
            )
            added += 1
        if added:
            self._append_log(f"已添加 {added} 个文件夹。")
        self._refresh_controls()
        return added

    def _remove_selected(self) -> None:
        if self.busy:
            return
        selected = list(self.tree.selection())
        if not selected:
            return
        for iid in selected:
            try:
                item_id = int(iid)
            except ValueError:
                continue
            item = self.items.pop(item_id, None)
            if item is not None:
                self.path_index.pop(item.path, None)
                self.order = [value for value in self.order if value != item_id]
            self.tree.delete(iid)
        self._append_log(f"已从列表移除 {len(selected)} 项。")
        self._refresh_controls()

    def _clear_list(self) -> None:
        if self.busy or not self.items:
            return
        if not messagebox.askyesno(
            "清空列表",
            "要从列表中移除所有文件夹吗？原文件夹和已有 zip 不会被删除。",
            parent=self,
        ):
            return
        for iid in self.tree.get_children():
            self.tree.delete(iid)
        self.items.clear()
        self.order.clear()
        self.path_index.clear()
        self._append_log("已清空列表。")
        self._refresh_controls()

    def _start_compression(self) -> None:
        if self.busy:
            return
        target_ids = self._target_ids()
        if not target_ids:
            return
        jobs = [(item_id, self.items[item_id].path) for item_id in target_ids]
        for item_id in target_ids:
            self._set_item_status(item_id, "pending", "等待压缩")
        overwrite = self.overwrite_var.get()
        self.busy = True
        self.total_count = len(jobs)
        self.completed_count = 0
        self.run_successes = 0
        self.run_failures = 0
        self.run_skips = 0
        self.current_item_id = None
        self.total_progress.configure(maximum=max(1, self.total_count), value=0)
        self.progress_text_var.set(f"压缩进度：0 / {self.total_count}")
        self.current_folder_var.set("当前文件夹：—")
        self.activity_var.set("当前文件夹：处理中…")
        self.busy_progress.start(12)
        self._append_log(f"──────── 开始压缩 {self.total_count} 个文件夹 ────────")
        self._refresh_controls()
        self.worker = threading.Thread(
            target=self._worker_main,
            args=(jobs, overwrite),
            daemon=True,
        )
        self.worker.start()

    def _worker_main(
        self,
        jobs: Sequence[tuple[int, Path]],
        overwrite: bool,
    ) -> None:
        try:
            for item_id, path in jobs:
                self.events.put(("item_running", item_id))
                try:
                    output = zip_folder(path, overwrite=overwrite)
                except CompressionError as exc:
                    self.events.put(
                        ("item_done", item_id, "failed", "失败", str(exc))
                    )
                except Exception as exc:
                    self.events.put(
                        (
                            "item_done",
                            item_id,
                            "failed",
                            "失败",
                            f"{type(exc).__name__}: {exc}",
                        )
                    )
                else:
                    if output is None:
                        self.events.put(
                            ("item_done", item_id, "exists", "跳过（已存在）", "")
                        )
                    else:
                        self.events.put(
                            ("item_done", item_id, "done", "完成", "")
                        )
        except Exception as exc:
            LOGGER.exception("Compression worker failed")
            self.events.put(
                ("worker_failed", f"{type(exc).__name__}: {exc}")
            )
        finally:
            self.events.put(("finished",))

    def _poll_events(self) -> None:
        try:
            while True:
                event = self.events.get_nowait()
                self._handle_event(event)
        except queue.Empty:
            pass
        except tk.TclError:
            return
        except Exception:
            LOGGER.exception("Compression GUI event handling failed")
        try:
            if self.winfo_exists():
                self.after(80, self._poll_events)
        except tk.TclError:
            pass

    def _handle_event(self, event: tuple) -> None:
        kind = event[0]
        if kind == "item_running":
            self.current_item_id = event[1]
            item = self.items.get(self.current_item_id)
            if item:
                self.current_folder_var.set(f"当前文件夹：{item.path.name}")
                self.activity_var.set("当前文件夹：压缩中…")
                self._set_item_status(item.id, "running", "压缩中")
            return
        if kind == "item_done":
            _, item_id, state, text, error = event
            item = self.items.get(item_id)
            if item:
                self._set_item_status(item_id, state, text)
                if state == "done":
                    self.run_successes += 1
                    self._append_log(f"{item.path.name}.zip → 已生成")
                elif state == "exists":
                    self.run_skips += 1
                    self._append_log(f"{item.path.name}.zip → {text}", logging.WARNING)
                elif state == "failed":
                    self.run_failures += 1
                    if error:
                        self._append_log(
                            f"{item.path.name} 压缩失败：{error}",
                            logging.ERROR,
                        )
                    else:
                        self._append_log(
                            f"{item.path.name} 压缩失败。",
                            logging.ERROR,
                        )
            self.completed_count += 1
            self.total_progress.configure(value=self.completed_count)
            self.progress_text_var.set(
                f"压缩进度：{self.completed_count} / {self.total_count}"
            )
            self.current_item_id = None
            return
        if kind == "finished":
            self.busy = False
            self.current_item_id = None
            self.busy_progress.stop()
            self.activity_var.set("当前文件夹：空闲")
            self.current_folder_var.set("当前文件夹：—")
            if self.run_failures:
                self._append_log(
                    f"压缩结束：成功 {self.run_successes}，"
                    f"跳过 {self.run_skips}，失败 {self.run_failures}。",
                    logging.WARNING,
                )
            else:
                self._append_log(
                    f"压缩完成：成功 {self.run_successes}，跳过 {self.run_skips}。"
                )
            self._refresh_controls()
            return
        if kind == "worker_failed":
            self._append_log(f"后台压缩异常：{event[1]}", logging.ERROR)
            return
        LOGGER.debug("Unknown compression GUI event: %r", event)

    def _set_item_status(self, item_id: int, state: str, status_text: str) -> None:
        item = self.items.get(item_id)
        if item is None:
            return
        item.state = state
        item.status_text = status_text
        self.tree.item(
            str(item_id),
            values=(item.path.name, str(item.path), status_text),
            tags=(state,),
        )

    def _on_close(self) -> None:
        if self.busy:
            messagebox.showwarning(
                "正在压缩",
                "当前还有文件夹正在压缩，请等待结束后再关闭窗口。",
                parent=self,
            )
            return
        self.destroy()


class DlunpackGUI:
    def __init__(
        self,
        root: tk.Tk,
        *,
        initial_paths: Sequence[Path] = (),
    ) -> None:
        self.root = root
        self.events: queue.Queue = queue.Queue()
        self.items: dict[int, QueueItem] = {}
        self.order: list[int] = []
        self.path_index: dict[Path, int] = {}
        self._id_counter = itertools.count(1)
        self.busy = False
        self.worker: threading.Thread | None = None
        self.current_item_id: int | None = None
        self.completed_count = 0
        self.total_count = 0
        self.run_successes = 0
        self.run_failures = 0
        self.password_count = 0

        password_store_env = os.environ.get("DLUNPACK_PASSWORD_STORE")
        store_path = (
            Path(password_store_env).expanduser()
            if password_store_env
            else default_password_store_path()
        )
        self.password_store = FilePasswordStore(store_path)
        settings_env = os.environ.get("DLUNPACK_SETTINGS_PATH")
        settings_path = (
            Path(settings_env).expanduser()
            if settings_env
            else default_settings_path()
        )
        self.directory_memory = LastFolderStore(settings_path)
        self._log_handler: QueueLogHandler | None = None

        self.root.title("dlunpack 自动解压")
        self.root.configure(bg=BG)
        self._set_window_icon()
        self._configure_window()
        self._setup_style()
        self._build_ui()
        self._setup_logging()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

        self._load_password_count()
        self._refresh_controls()
        self._append_log(
            "dlunpack 已就绪。添加文件后自动开始解压；完成后窗口保持打开。",
            logging.INFO,
        )
        self.root.after(80, self._poll_events)
        if initial_paths:
            first = Path(initial_paths[0]).expanduser()
            self.directory_memory.remember(first.parent)
            self.add_paths(initial_paths)

    def _set_window_icon(self) -> None:
        icon_path = PROJECT_ROOT / "assets" / "AppIcon.png"
        if not icon_path.is_file():
            return
        try:
            self._window_icon = tk.PhotoImage(file=str(icon_path))
            self.root.iconphoto(True, self._window_icon)
        except (tk.TclError, OSError):
            self._window_icon = None

    def _configure_window(self) -> None:
        screen_width = self.root.winfo_screenwidth()
        screen_height = self.root.winfo_screenheight()
        width = min(1220, max(940, screen_width - 120))
        height = min(840, max(640, screen_height - 170))
        x = max(0, (screen_width - width) // 2)
        y = max(0, (screen_height - height) // 2)
        self.root.geometry(f"{width}x{height}+{x}+{y}")
        self.root.minsize(900, 620)

    def _setup_style(self) -> None:
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        style.configure(
            ".",
            background=BG,
            foreground=FG,
            font=("PingFang SC", 13),
        )
        style.configure("TFrame", background=BG)
        style.configure("TLabel", background=BG, foreground=FG)
        style.configure(
            "Secondary.TButton",
            background=PANEL_ALT,
            foreground=FG,
            padding=(14, 8),
            borderwidth=0,
            relief="flat",
            focuscolor=PANEL_ALT,
        )
        style.map(
            "Secondary.TButton",
            background=[
                ("active", "#303845"),
                ("disabled", "#20252c"),
            ],
            foreground=[
                ("active", FG),
                ("disabled", "#5d6772"),
            ],
        )
        style.configure(
            "Primary.TButton",
            background=ACCENT,
            foreground="#ffffff",
            padding=(28, 11),
            borderwidth=0,
            relief="flat",
            focuscolor=ACCENT,
            font=("PingFang SC", 15, "bold"),
        )
        style.map(
            "Primary.TButton",
            background=[
                ("active", ACCENT_ACTIVE),
                ("disabled", ACCENT_DISABLED),
            ],
            foreground=[
                ("active", "#ffffff"),
                ("disabled", "#87968d"),
            ],
        )
        style.configure(
            "Dark.TCheckbutton",
            background=BG,
            foreground=MUTED,
            focuscolor=BG,
            padding=(0, 4),
            font=("PingFang SC", 11),
        )
        style.map(
            "Dark.TCheckbutton",
            background=[("active", BG)],
            foreground=[("active", FG)],
        )
        style.configure(
            "Treeview",
            background=PANEL,
            fieldbackground=PANEL,
            foreground=FG,
            rowheight=34,
            borderwidth=0,
            relief="flat",
        )
        style.map(
            "Treeview",
            background=[("selected", SELECTED_BG)],
            foreground=[("selected", "#ffffff")],
        )
        style.configure(
            "Treeview.Heading",
            background=PANEL_ALT,
            foreground=MUTED,
            relief="flat",
            borderwidth=0,
            padding=(8, 8),
            font=("PingFang SC", 12, "bold"),
        )
        style.map(
            "Treeview.Heading",
            background=[("active", PANEL_ALT)],
        )
        style.configure(
            "Total.Horizontal.TProgressbar",
            troughcolor=PANEL_ALT,
            background=ACCENT,
            bordercolor=BORDER,
            lightcolor=ACCENT,
            darkcolor=ACCENT,
            thickness=13,
        )
        style.configure(
            "Busy.Horizontal.TProgressbar",
            troughcolor=PANEL_ALT,
            background="#5a7a96",
            bordercolor=BORDER,
            lightcolor="#5a7a96",
            darkcolor="#5a7a96",
            thickness=6,
        )
        style.configure(
            "Vertical.TScrollbar",
            background=PANEL_ALT,
            troughcolor=PANEL,
            bordercolor=PANEL,
            arrowcolor=MUTED,
        )
        style.configure(
            "Horizontal.TScrollbar",
            background=PANEL_ALT,
            troughcolor=PANEL,
            bordercolor=PANEL,
            arrowcolor=MUTED,
        )

    def _create_toolbar_button(
        self,
        parent: tk.Misc,
        text: str,
        command,
    ) -> ttk.Button:
        return ttk.Button(
            parent,
            text=text,
            style="Secondary.TButton",
            command=command,
        )

    def _build_ui(self) -> None:
        main = tk.Frame(self.root, bg=BG, padx=18, pady=16)
        main.pack(fill="both", expand=True)
        main.columnconfigure(0, weight=1)
        main.rowconfigure(2, weight=3)
        main.rowconfigure(4, weight=2)

        header = tk.Frame(main, bg=BG)
        header.grid(row=0, column=0, sticky="ew")
        tk.Label(
            header,
            text="自动解压队列",
            bg=BG,
            fg=FG,
            font=("PingFang SC", 22, "bold"),
        ).pack(side="left")
        tk.Label(
            header,
            text="添加即自动解压 · 密码记忆 · 递归解包",
            bg=BG,
            fg=MUTED,
            font=("PingFang SC", 12),
        ).pack(side="left", padx=(14, 0), pady=(8, 0))

        toolbar = tk.Frame(main, bg=BG)
        toolbar.grid(row=1, column=0, sticky="ew", pady=(12, 10))
        self.add_files_button = self._create_toolbar_button(
            toolbar, "添加文件", self._choose_files
        )
        self.add_files_button.pack(side="left")
        self.add_folder_button = self._create_toolbar_button(
            toolbar, "添加文件夹", self._choose_folder
        )
        self.add_folder_button.pack(side="left", padx=(8, 0))
        self.remove_button = self._create_toolbar_button(
            toolbar, "从列表移除", self._remove_selected
        )
        self.remove_button.pack(side="left", padx=(8, 0))
        self.clear_button = self._create_toolbar_button(
            toolbar, "清空列表", self._clear_list
        )
        self.clear_button.pack(side="left", padx=(8, 0))

        self.password_button = self._create_toolbar_button(
            toolbar, "密码记录", self._show_password_records
        )
        self.password_button.pack(side="right")
        self.compress_button = self._create_toolbar_button(
            toolbar, "压缩文件夹", self._open_compression
        )
        self.compress_button.pack(side="right", padx=(0, 8))
        tk.Label(
            toolbar,
            text="文件夹会递归扫描",
            bg=BG,
            fg=MUTED,
            font=("PingFang SC", 11),
        ).pack(side="right", padx=(0, 12), pady=(6, 0))

        list_frame = tk.Frame(
            main,
            bg=PANEL,
            highlightthickness=1,
            highlightbackground=BORDER,
        )
        list_frame.grid(row=2, column=0, sticky="nsew")
        list_frame.rowconfigure(0, weight=1)
        list_frame.columnconfigure(0, weight=1)

        columns = ("name", "size", "kind", "path", "status")
        self.tree = ttk.Treeview(
            list_frame,
            columns=columns,
            show="headings",
            selectmode="extended",
        )
        for column, text in (
            ("name", "文件名"),
            ("size", "大小"),
            ("kind", "类型"),
            ("path", "路径"),
            ("status", "状态"),
        ):
            self.tree.heading(column, text=text, anchor="w")
        self.tree.column("name", width=230, minwidth=150, anchor="w")
        self.tree.column("size", width=100, minwidth=80, anchor="w")
        self.tree.column("kind", width=120, minwidth=90, anchor="w")
        self.tree.column("path", width=480, minwidth=240, anchor="w", stretch=True)
        self.tree.column("status", width=180, minwidth=140, anchor="w")
        self.tree.grid(row=0, column=0, sticky="nsew")
        self.tree.tag_configure("pending", background=PANEL, foreground=FG)
        self.tree.tag_configure(
            "running", background="#3a3220", foreground=WARNING_TEXT
        )
        self.tree.tag_configure("done", background="#1e3527", foreground="#dff5e6")
        self.tree.tag_configure("exists", background="#253140", foreground="#dbe8f6")
        self.tree.tag_configure("failed", background="#3c2224", foreground=ERROR_TEXT)
        self.tree.tag_configure("ignored", background="#25292f", foreground=MUTED)
        self.tree.bind("<<TreeviewSelect>>", lambda _event: self._refresh_controls())
        self.tree.bind("<Delete>", lambda _event: self._remove_selected())

        vertical = ttk.Scrollbar(
            list_frame, orient="vertical", command=self.tree.yview
        )
        vertical.grid(row=0, column=1, sticky="ns")
        horizontal = ttk.Scrollbar(
            list_frame, orient="horizontal", command=self.tree.xview
        )
        horizontal.grid(row=1, column=0, sticky="ew")
        self.tree.configure(
            yscrollcommand=vertical.set,
            xscrollcommand=horizontal.set,
        )

        status_panel = tk.Frame(
            main,
            bg=PANEL,
            highlightthickness=1,
            highlightbackground=BORDER,
        )
        status_panel.grid(row=3, column=0, sticky="ew", pady=(12, 0))
        status_panel.columnconfigure(0, weight=1)
        status_inner = tk.Frame(status_panel, bg=PANEL, padx=14, pady=12)
        status_inner.grid(row=0, column=0, sticky="ew")
        status_inner.columnconfigure(0, weight=1)

        self.current_file_var = tk.StringVar(value="当前文件：—")
        self.current_step_var = tk.StringVar(value="当前步骤：等待添加文件")
        self.progress_text_var = tk.StringVar(value="解压进度：0 / 0")
        self.activity_var = tk.StringVar(value="当前文件：空闲")

        tk.Label(
            status_inner,
            textvariable=self.current_file_var,
            bg=PANEL,
            fg=FG,
            font=("PingFang SC", 14, "bold"),
            anchor="w",
        ).grid(row=0, column=0, sticky="ew")
        tk.Label(
            status_inner,
            textvariable=self.current_step_var,
            bg=PANEL,
            fg=MUTED,
            font=("PingFang SC", 12),
            anchor="w",
        ).grid(row=1, column=0, sticky="ew", pady=(4, 10))
        tk.Label(
            status_inner,
            textvariable=self.progress_text_var,
            bg=PANEL,
            fg=FG,
            font=("PingFang SC", 12, "bold"),
            anchor="w",
        ).grid(row=2, column=0, sticky="ew")
        self.total_progress = ttk.Progressbar(
            status_inner,
            style="Total.Horizontal.TProgressbar",
            mode="determinate",
            maximum=1,
            value=0,
        )
        self.total_progress.grid(row=3, column=0, sticky="ew", pady=(6, 0))

        activity_row = tk.Frame(status_inner, bg=PANEL)
        activity_row.grid(row=4, column=0, sticky="ew", pady=(10, 0))
        tk.Label(
            activity_row,
            textvariable=self.activity_var,
            bg=PANEL,
            fg=MUTED,
            font=("PingFang SC", 11),
        ).pack(side="left")
        self.busy_progress = ttk.Progressbar(
            activity_row,
            style="Busy.Horizontal.TProgressbar",
            mode="indeterminate",
        )
        self.busy_progress.pack(side="left", fill="x", expand=True, padx=(10, 0))

        log_panel = tk.Frame(
            main,
            bg=PANEL,
            highlightthickness=1,
            highlightbackground=BORDER,
        )
        log_panel.grid(row=4, column=0, sticky="nsew", pady=(12, 0))
        log_panel.rowconfigure(1, weight=1)
        log_panel.columnconfigure(0, weight=1)
        tk.Label(
            log_panel,
            text="运行日志",
            bg=PANEL,
            fg=MUTED,
            font=("PingFang SC", 11, "bold"),
            anchor="w",
        ).grid(row=0, column=0, sticky="ew", padx=12, pady=(8, 4))
        self.log_text = tk.Text(
            log_panel,
            height=8,
            bg=PANEL_ALT,
            fg=FG,
            insertbackground=FG,
            relief="flat",
            borderwidth=0,
            padx=9,
            pady=7,
            wrap="word",
            font=("Menlo", 11),
            state="disabled",
        )
        self.log_text.grid(row=1, column=0, sticky="nsew", padx=10, pady=(0, 10))
        self.log_text.tag_configure("error", foreground=ERROR_TEXT)
        self.log_text.tag_configure("warning", foreground=WARNING_TEXT)
        log_scroll = ttk.Scrollbar(
            log_panel, orient="vertical", command=self.log_text.yview
        )
        log_scroll.grid(row=1, column=1, sticky="ns")
        self.log_text.configure(yscrollcommand=log_scroll.set)

        footer = tk.Frame(main, bg=BG)
        footer.grid(row=5, column=0, sticky="ew", pady=(14, 0))
        tk.Label(
            footer,
            text="添加后自动开始解压；完成后窗口保持打开；结果默认放回源文件夹。",
            bg=BG,
            fg=MUTED,
            font=("PingFang SC", 11),
        ).pack(side="left")
        self.retry_button = ttk.Button(
            footer,
            text="重试失败",
            style="Primary.TButton",
            command=self._retry_failed,
        )
        self._retry_visible = False

    def _setup_logging(self) -> None:
        logger = logging.getLogger("dlunpack")
        logger.setLevel(logging.INFO)
        for handler in list(logger.handlers):
            if isinstance(handler, QueueLogHandler):
                logger.removeHandler(handler)
        self._log_handler = QueueLogHandler(self.events)
        self._log_handler.setLevel(logging.INFO)
        logger.addHandler(self._log_handler)
        logger.propagate = False

    def _load_password_count(self) -> None:
        try:
            self.password_count = len(self.password_store.load())
        except PasswordStoreError as exc:
            self.password_count = 0
            self._append_log(f"密码记录读取失败：{exc}", logging.ERROR)
        self._update_password_button()

    def _update_password_button(self) -> None:
        self.password_button.configure(text=f"密码记录 ({self.password_count})")

    def _set_password_count(self, count: int) -> None:
        self.password_count = count
        self._update_password_button()

    def _append_log(self, message: str, levelno: int = logging.INFO) -> None:
        if not hasattr(self, "log_text"):
            return
        tag = ""
        if levelno >= logging.ERROR:
            tag = "error"
        elif levelno >= logging.WARNING:
            tag = "warning"
        self.log_text.configure(state="normal")
        self.log_text.insert("end", message.rstrip() + "\n", tag)
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def _poll_events(self) -> None:
        try:
            while True:
                event = self.events.get_nowait()
                self._handle_event(event)
        except queue.Empty:
            pass
        except tk.TclError:
            return
        except Exception:
            LOGGER.exception("GUI event handling failed")
        try:
            if self.root.winfo_exists():
                self.root.after(80, self._poll_events)
        except tk.TclError:
            pass

    def _handle_event(self, event: tuple) -> None:
        kind = event[0]
        if kind == "log":
            _, message, levelno = event
            self._append_log(message, levelno)
            self._handle_log_status(message)
        elif kind == "item_running":
            self.current_item_id = event[1]
            item = self.items.get(self.current_item_id)
            if item:
                self.current_file_var.set(f"当前文件：{item.path.name}")
                self.current_step_var.set("当前步骤：准备解压…")
                self.activity_var.set("当前文件：处理中…")
                self._set_item_status(item.id, "running", "解压中")
            self._refresh_controls()
        elif kind == "item_done":
            _, item_id, state, text, error = event
            item = self.items.get(item_id)
            if item:
                self._set_item_status(item_id, state, text)
                if state == "done":
                    self.run_successes += 1
                elif state == "failed":
                    self.run_failures += 1
                if state == "failed" and error:
                    self._append_log(f"错误摘要：{error}", logging.ERROR)
                self._append_log(f"{item.path.name} → {text}", logging.INFO)
            self.completed_count += 1
            self.total_progress.configure(value=self.completed_count)
            self.progress_text_var.set(
                f"解压进度：{self.completed_count} / {self.total_count}"
            )
            self.current_item_id = None
            self._refresh_controls()
        elif kind == "prompt":
            self._handle_prompt(event[1])
        elif kind == "password_saved":
            self._set_password_count(self.password_count + 1)
        elif kind == "run_finished":
            self._finish_run()
        elif kind == "worker_failed":
            self._append_log(f"后台任务异常：{event[1]}", logging.ERROR)
        else:
            LOGGER.debug("Unknown GUI event: %r", event)

    def _handle_log_status(self, message: str) -> None:
        line = message.strip()
        match = re.match(r"^第\s*(\d+)\s*层:\s*(.+)$", line)
        if match and self.busy:
            layer, description = match.group(1), match.group(2)
            self.current_step_var.set(f"当前步骤：第 {layer} 层 · {description}")
            if self.current_item_id is not None:
                self._set_item_status(
                    self.current_item_id,
                    "running",
                    f"解压中 · 第{layer}层",
                )
            return
        if line.startswith("开始:") and self.busy:
            source = line.split(":", 1)[1].strip()
            self.current_file_var.set(f"当前文件：{Path(source).name}")

    def _handle_prompt(self, request: PromptRequest) -> None:
        self.current_step_var.set("当前步骤：等待密码输入…")
        if self.current_item_id is not None:
            self._set_item_status(self.current_item_id, "running", "等待密码")
        dialog = PasswordDialog(self.root, request.label)
        self.root.wait_window(dialog)
        request.answer = dialog.result
        request.event.set()
        if request.answer is None:
            self._append_log(f"已取消密码输入：{request.label}", logging.WARNING)
            self.current_step_var.set("当前步骤：已取消密码输入")
        else:
            self.current_step_var.set("当前步骤：继续解压…")

    def _set_item_status(self, item_id: int, state: str, status_text: str) -> None:
        item = self.items.get(item_id)
        if item is None:
            return
        item.state = state
        item.status_text = status_text
        self.tree.item(
            str(item_id),
            values=(
                item.path.name,
                item.size_text,
                item.kind_text,
                str(item.path),
                status_text,
            ),
            tags=(state,),
        )

    def _choose_files(self) -> None:
        options = {
            "parent": self.root,
            "title": "选择要解压的文件",
        }
        initial = _initial_dialog_directory(self.directory_memory)
        if initial:
            options["initialdir"] = initial
        paths = filedialog.askopenfilenames(**options)
        if paths:
            self.directory_memory.remember(Path(paths[0]).parent)
            self.add_paths([Path(path) for path in paths])

    def _choose_folder(self) -> None:
        options = {
            "parent": self.root,
            "title": "选择下载文件夹",
            "mustexist": True,
        }
        initial = _initial_dialog_directory(self.directory_memory)
        if initial:
            options["initialdir"] = initial
        path = filedialog.askdirectory(**options)
        if path:
            self.directory_memory.remember(Path(path).parent)
            self.add_paths([Path(path)])

    def add_paths(self, paths: Sequence[Path]) -> None:
        added = 0
        self.root.configure(cursor="watch")
        self.root.update_idletasks()
        try:
            for raw_path in paths:
                path = Path(raw_path).expanduser().resolve()
                if not path.exists():
                    self._append_log(f"路径不存在，已跳过：{path}", logging.WARNING)
                    continue
                if path in self.path_index:
                    self._append_log(f"已在列表中：{path}", logging.WARNING)
                    continue
                kind_text, size_text = describe_path(path)
                if not path.is_dir() and is_excluded_artifact(path):
                    state, status_text = "ignored", "成品包（不解压）"
                else:
                    state, status_text = "pending", "待解压"
                item_id = next(self._id_counter)
                item = QueueItem(
                    id=item_id,
                    path=path,
                    kind_text=kind_text,
                    size_text=size_text,
                    state=state,
                    status_text=status_text,
                )
                self.items[item_id] = item
                self.order.append(item_id)
                self.path_index[path] = item_id
                self.tree.insert(
                    "",
                    "end",
                    iid=str(item_id),
                    values=(
                        path.name,
                        size_text,
                        kind_text,
                        str(path),
                        status_text,
                    ),
                    tags=(state,),
                )
                added += 1
        finally:
            self.root.configure(cursor="")
        if added:
            self._append_log(f"已添加 {added} 个路径。", logging.INFO)
        self._refresh_controls()
        self._auto_start_if_needed()

    def _remove_selected(self) -> None:
        if self.busy:
            return
        selected = list(self.tree.selection())
        if not selected:
            return
        for iid in selected:
            try:
                item_id = int(iid)
            except ValueError:
                continue
            item = self.items.pop(item_id, None)
            if item is not None:
                self.path_index.pop(item.path, None)
                self.order = [value for value in self.order if value != item_id]
            self.tree.delete(iid)
        self._append_log(f"已从列表移除 {len(selected)} 项。", logging.INFO)
        self._refresh_controls()

    def _clear_list(self) -> None:
        if self.busy or not self.items:
            return
        if not messagebox.askyesno(
            "清空列表",
            "要从列表中移除所有文件吗？原文件不会被删除。",
            parent=self.root,
        ):
            return
        for iid in self.tree.get_children():
            self.tree.delete(iid)
        self.items.clear()
        self.order.clear()
        self.path_index.clear()
        self._append_log("已清空列表。", logging.INFO)
        self._refresh_controls()

    def _start(self, *, include_failed: bool = False) -> None:
        if self.busy:
            return
        target_ids = [
            item_id
            for item_id in self.order
            if self.items[item_id].state == "pending"
            or (include_failed and self.items[item_id].state == "failed")
        ]
        if not target_ids:
            return

        jobs = [(item_id, self.items[item_id].path) for item_id in target_ids]
        vault = self._prepare_vault()
        self.busy = True
        self.total_count = len(jobs)
        self.completed_count = 0
        self.run_successes = 0
        self.run_failures = 0
        self.current_item_id = None
        self.total_progress.configure(maximum=max(1, self.total_count), value=0)
        self.progress_text_var.set(f"解压进度：0 / {self.total_count}")
        self.current_file_var.set("当前文件：—")
        self.current_step_var.set("当前步骤：准备解压…")
        self.activity_var.set("当前文件：处理中…")
        self.busy_progress.start(12)
        self._append_log(
            f"──────── 开始解压 {self.total_count} 项 ────────",
            logging.INFO,
        )
        self._refresh_controls()
        self.worker = threading.Thread(
            target=self._worker_main,
            args=(jobs, vault),
            daemon=True,
        )
        self.worker.start()

    def _auto_start_if_needed(self) -> None:
        if self.busy:
            return
        if any(item.state == "pending" for item in self.items.values()):
            self._start()

    def _retry_failed(self) -> None:
        if self.busy:
            return
        if not self._has_failed():
            return
        self._start(include_failed=True)

    def _prepare_vault(self) -> PasswordVault:
        try:
            stored = self.password_store.load()
        except PasswordStoreError as exc:
            self._append_log(
                f"密码记录读取失败，本次不会自动尝试历史密码；但仍可手动输入。{exc}",
                logging.ERROR,
            )
            return PasswordVault([])

        self._set_password_count(len(stored))

        def remember(password: str) -> None:
            try:
                added = self.password_store.remember(password)
            except PasswordStoreError as exc:
                self.events.put(("log", f"密码记录写入失败：{exc}", logging.ERROR))
                return
            if added:
                self.events.put(("password_saved",))
                self.events.put(
                    (
                        "log",
                        "已记住本次成功使用的密码，下次会自动尝试。",
                        logging.INFO,
                    )
                )

        return PasswordVault(stored, on_success=remember)

    def _worker_main(
        self,
        jobs: Sequence[tuple[int, Path]],
        vault: PasswordVault,
    ) -> None:
        def prompt_callback(label: str) -> str | None:
            request = PromptRequest(label, threading.Event())
            self.events.put(("prompt", request))
            request.event.wait()
            return request.answer

        try:
            for item_id, path in jobs:
                self.events.put(("item_running", item_id))
                try:
                    unpacker = Unpacker(
                        vault=vault,
                        prompt=prompt_callback,
                        output_dir=None,
                        recursive=path.is_dir(),
                        max_depth=10,
                    )
                    outcomes = unpacker.run([path])
                except Exception as exc:  # keep the rest of the queue running
                    self.events.put(("log", f"后台异常：{type(exc).__name__}: {exc}", logging.ERROR))
                    outcomes = [
                        JobOutcome(
                            source=path,
                            status="failed",
                            error=f"{type(exc).__name__}: {exc}",
                        )
                    ]
                state, text, error = summarize_outcomes(outcomes)
                self.events.put(("item_done", item_id, state, text, error))
        except Exception as exc:
            LOGGER.exception("Worker failed")
            self.events.put(("worker_failed", f"{type(exc).__name__}: {exc}"))
        finally:
            self.events.put(("run_finished",))

    def _finish_run(self) -> None:
        self.busy = False
        self.current_item_id = None
        self.busy_progress.stop()
        self.activity_var.set("当前文件：空闲")
        self.current_file_var.set("当前文件：—")
        if self._has_pending():
            self._append_log("发现新加入的待解压文件，自动继续。", logging.INFO)
            self._auto_start_if_needed()
            return
        if self.run_failures:
            self.current_step_var.set(
                f"处理结束：成功 {self.run_successes} 项，失败 {self.run_failures} 项"
            )
            self._append_log(
                f"处理结束：成功 {self.run_successes} 项，失败 {self.run_failures} 项。",
                logging.WARNING,
            )
        else:
            self.current_step_var.set("处理完成，窗口保持打开。")
            self._append_log("处理完成，窗口保持打开。", logging.INFO)
        self._refresh_controls()

    def _has_pending(self) -> bool:
        return any(item.state == "pending" for item in self.items.values())

    def _has_failed(self) -> bool:
        return any(item.state == "failed" for item in self.items.values())

    def _refresh_controls(self) -> None:
        if not hasattr(self, "retry_button"):
            return
        if self.busy:
            for button in (
                self.remove_button,
                self.clear_button,
                self.password_button,
                self.compress_button,
            ):
                button.configure(state="disabled")
            self.add_files_button.configure(state="normal")
            self.add_folder_button.configure(state="normal")
            if self._retry_visible:
                self.retry_button.pack_forget()
                self._retry_visible = False
            return

        self.add_files_button.configure(state="normal")
        self.add_folder_button.configure(state="normal")
        self.password_button.configure(state="normal")
        self.compress_button.configure(state="normal")
        self.remove_button.configure(
            state="normal" if self.tree.selection() else "disabled"
        )
        self.clear_button.configure(state="normal" if self.items else "disabled")

        failed_count = sum(
            1 for item in self.items.values() if item.state == "failed"
        )
        if failed_count:
            self.retry_button.configure(text=f"重试失败 ({failed_count})")
            if not self._retry_visible:
                self.retry_button.pack(side="right")
                self._retry_visible = True
        else:
            if self._retry_visible:
                self.retry_button.pack_forget()
                self._retry_visible = False

    def _show_password_records(self) -> None:
        if self.busy:
            return
        try:
            stored = self.password_store.load()
        except PasswordStoreError as exc:
            self._append_log(f"密码记录读取失败：{exc}", logging.ERROR)
            messagebox.showerror(
                "密码记录",
                f"无法读取密码记录：\n{exc}",
                parent=self.root,
            )
            return
        self._set_password_count(len(stored))
        dialog = PasswordManagerDialog(
            self.root,
            self.password_store,
            stored,
        )
        dialog.update_idletasks()
        dialog.grab_set()
        dialog.focus_force()
        self.root.wait_window(dialog)
        self._set_password_count(len(dialog.passwords))
        if dialog.changed:
            self._append_log("密码记录已更新。", logging.INFO)

    def _open_compression(self) -> None:
        if self.busy:
            return
        dialog = CompressionDialog(
            self.root,
            directory_memory=self.directory_memory,
        )
        dialog.update_idletasks()
        dialog.grab_set()
        dialog.focus_force()
        self.root.wait_window(dialog)
        self._refresh_controls()

    def _on_close(self) -> None:
        if self.busy:
            messagebox.showwarning(
                "正在解压",
                "当前还有解压任务在执行，请等待结束后再关闭窗口。",
                parent=self.root,
            )
            return
        if self._log_handler is not None:
            logging.getLogger("dlunpack").removeHandler(self._log_handler)
            self._log_handler = None
        self.root.destroy()


def main(argv: Sequence[str] | None = None) -> int:
    raw_arguments = list(sys.argv[1:] if argv is None else argv)
    clean_arguments = [
        argument for argument in raw_arguments if not argument.startswith("-psn_")
    ]
    parser = argparse.ArgumentParser(
        prog="dlunpack-gui",
        description="dlunpack 的常驻图形界面。",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help=argparse.SUPPRESS,
    )
    parser.add_argument("paths", nargs="*", type=Path, help="启动时加入队列的文件或文件夹")
    args = parser.parse_args(clean_arguments)

    root = tk.Tk()
    if args.self_test:
        root.withdraw()
    app = DlunpackGUI(root, initial_paths=args.paths)
    if args.self_test:
        root.update_idletasks()
        root.update()
        app._on_close()
        print("dlunpack gui self-test ok")
        return 0
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
