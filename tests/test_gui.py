from __future__ import annotations

import gc
import logging
import os
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from dlunpack.gui import (
    CompressionDialog,
    DlunpackGUI,
    PasswordDialog,
    PasswordManagerDialog,
    describe_path,
    format_size,
    summarize_outcomes,
)
from dlunpack.passwords import FilePasswordStore
from dlunpack.pipeline import JobOutcome
from dlunpack.settings import LastFolderStore
from dlunpack.tools import find_7zz, run_command


class GuiHelperTests(unittest.TestCase):
    def test_format_size(self) -> None:
        self.assertEqual(format_size(0), "0 B")
        self.assertEqual(format_size(1024), "1.0 KB")
        self.assertEqual(format_size(1024 * 1024), "1.0 MB")

    def test_summarize_outcomes(self) -> None:
        source = Path("/tmp/example.7z")
        success = JobOutcome(source=source, status="success")
        exists = JobOutcome(source=source, status="exists")
        failed = JobOutcome(source=source, status="failed", error="bad archive")

        self.assertEqual(summarize_outcomes([])[0], "ignored")
        self.assertEqual(summarize_outcomes([success]), ("done", "完成", None))
        self.assertEqual(summarize_outcomes([exists])[0], "exists")
        self.assertEqual(summarize_outcomes([failed])[0], "failed")
        mixed = summarize_outcomes([success, exists])
        self.assertEqual(mixed[0], "done")
        self.assertIn("已存在", mixed[1])
        partial = summarize_outcomes([success, failed])
        self.assertEqual(partial[0], "failed")
        self.assertIn("部分失败", partial[1])


class GuiWindowTests(unittest.TestCase):
    def setUp(self) -> None:
        self._gc_enabled = gc.isenabled()
        gc.disable()

    def tearDown(self) -> None:
        # Tk objects form reference cycles. Collect them on the main thread
        # before a later worker thread can run GC and delete Tcl off-thread.
        gc.collect()
        if self._gc_enabled:
            gc.enable()

    def test_window_stays_open_after_extraction(self) -> None:
        try:
            import tkinter as tk
        except ImportError:
            self.skipTest("tkinter is not available")
        from dlunpack.gui import DlunpackGUI

        with tempfile.TemporaryDirectory(prefix="dlunpack-gui-") as temporary:
            root_dir = Path(temporary)
            source_dir = root_dir / "downloads"
            source_dir.mkdir()
            archive = source_dir / "hello.zip"
            with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("hello.txt", b"hello gui\n")

            logger = logging.getLogger("dlunpack")
            old_level = logger.level
            old_propagate = logger.propagate
            old_handlers = list(logger.handlers)
            app = None
            root = None
            try:
                with patch.dict(
                    os.environ,
                    {
                        "DLUNPACK_PASSWORD_STORE": str(
                            root_dir / "passwords.json"
                        )
                    },
                ):
                    try:
                        root = tk.Tk()
                    except tk.TclError as exc:
                        self.skipTest(f"Tk display is not available: {exc}")
                    root.withdraw()
                    app = DlunpackGUI(root)
                    app.add_paths([archive])

                    self.assertTrue(app.busy)
                    self.assertEqual(len(app.items), 1)
                    self.assertEqual(app.tree.item("1", "tags"), ("pending",))
                    self.assertEqual(describe_path(archive)[0], "ZIP")

                    deadline = time.monotonic() + 10

                    def poll_completion() -> None:
                        if not app.busy or time.monotonic() > deadline:
                            root.quit()
                        else:
                            root.after(50, poll_completion)

                    root.after(50, poll_completion)
                    root.mainloop()

                    self.assertFalse(app.busy)
                    self.assertTrue(root.winfo_exists())
                    self.assertTrue((source_dir / "hello.txt").is_file())
                    self.assertEqual(app.items[1].state, "done")
                    self.assertEqual(app.items[1].status_text, "完成")
                    self.assertEqual(app.progress_text_var.get(), "解压进度：1 / 1")
                    self.assertIn("处理完成", app.current_step_var.get())
                    self.assertTrue(archive.exists())
            finally:
                if app is not None:
                    if app.busy:
                        root.destroy()
                    else:
                        app._on_close()
                elif root is not None:
                    root.destroy()
                logger.setLevel(old_level)
                logger.propagate = old_propagate
                for handler in list(logger.handlers):
                    if handler not in old_handlers:
                        logger.removeHandler(handler)

    def test_password_prompt_success_is_remembered(self) -> None:
        try:
            import tkinter as tk
        except ImportError:
            self.skipTest("tkinter is not available")

        with tempfile.TemporaryDirectory(prefix="dlunpack-gui-") as temporary:
            root_dir = Path(temporary)
            source_dir = root_dir / "downloads"
            source_dir.mkdir()
            work = root_dir / "work"
            work.mkdir()
            (work / "hello.txt").write_text("encrypted gui payload\n")
            archive = source_dir / "encrypted.7z"
            result = run_command(
                [find_7zz(), "a", "-pSECRET", "-mhe=on", str(archive), "hello.txt"],
                cwd=work,
            )
            self.assertEqual(result.returncode, 0, result.output)

            logger = logging.getLogger("dlunpack")
            old_level = logger.level
            old_propagate = logger.propagate
            old_handlers = list(logger.handlers)
            app = None
            root = None
            watcher_active = [True]
            prompts_seen: list[PasswordDialog] = []
            try:
                with patch.dict(
                    os.environ,
                    {
                        "DLUNPACK_PASSWORD_STORE": str(
                            root_dir / "passwords.json"
                        )
                    },
                ):
                    try:
                        root = tk.Tk()
                    except tk.TclError as exc:
                        self.skipTest(f"Tk display is not available: {exc}")
                    root.withdraw()
                    app = DlunpackGUI(root)
                    app.add_paths([archive])
                    self.assertTrue(app.busy)

                    def watch_for_prompt() -> None:
                        if not watcher_active[0]:
                            return
                        for child in root.winfo_children():
                            if isinstance(child, PasswordDialog):
                                prompts_seen.append(child)
                                child.entry.insert(0, "SECRET")
                                child._ok()
                        root.after(50, watch_for_prompt)

                    root.after(50, watch_for_prompt)
                    deadline = time.monotonic() + 10

                    def poll_completion() -> None:
                        if not app.busy or time.monotonic() > deadline:
                            root.quit()
                        else:
                            root.after(50, poll_completion)

                    root.after(50, poll_completion)
                    root.mainloop()
                    watcher_active[0] = False

                    self.assertFalse(app.busy)
                    self.assertEqual(len(prompts_seen), 1)
                    self.assertTrue((source_dir / "hello.txt").is_file())
                    self.assertEqual(app.items[1].state, "done")
                    stored = FilePasswordStore(root_dir / "passwords.json").load()
                    self.assertEqual(stored, ["SECRET"])
                    self.assertEqual(app.password_count, 1)
            finally:
                watcher_active[0] = False
                if root is not None:
                    for child in root.winfo_children():
                        if isinstance(child, PasswordDialog):
                            child._cancel()
                if app is not None:
                    if app.busy:
                        root.destroy()
                    else:
                        app._on_close()
                elif root is not None:
                    root.destroy()
                logger.setLevel(old_level)
                logger.propagate = old_propagate
                for handler in list(logger.handlers):
                    if handler not in old_handlers:
                        logger.removeHandler(handler)

    def test_auto_queue_processes_files_added_while_running(self) -> None:
        try:
            import tkinter as tk
        except ImportError:
            self.skipTest("tkinter is not available")

        with tempfile.TemporaryDirectory(prefix="dlunpack-gui-") as temporary:
            root_dir = Path(temporary)
            source_dir = root_dir / "downloads"
            source_dir.mkdir()
            archives = []
            for archive_name, member, content in (
                ("first.zip", "one.txt", b"one"),
                ("second.zip", "two.txt", b"two"),
            ):
                archive = source_dir / archive_name
                with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
                    zf.writestr(member, content)
                archives.append(archive)

            logger = logging.getLogger("dlunpack")
            old_level = logger.level
            old_propagate = logger.propagate
            old_handlers = list(logger.handlers)
            app = None
            root = None
            try:
                with patch.dict(
                    os.environ,
                    {
                        "DLUNPACK_PASSWORD_STORE": str(
                            root_dir / "passwords.json"
                        )
                    },
                ):
                    try:
                        root = tk.Tk()
                    except tk.TclError as exc:
                        self.skipTest(f"Tk display is not available: {exc}")
                    root.withdraw()
                    app = DlunpackGUI(root)
                    app.add_paths([archives[0]])
                    self.assertTrue(app.busy)
                    app.add_paths([archives[1]])
                    self.assertEqual(len(app.items), 2)
                    self.assertEqual(app.items[2].state, "pending")
                    self.assertTrue(app.busy)
                    self.assertEqual(
                        str(app.add_files_button.cget("state")), "normal"
                    )

                    deadline = time.monotonic() + 10

                    def poll_completion() -> None:
                        if (
                            not app.busy
                            and all(item.state != "pending" for item in app.items.values())
                        ) or time.monotonic() > deadline:
                            root.quit()
                        else:
                            root.after(50, poll_completion)

                    root.after(50, poll_completion)
                    root.mainloop()

                    self.assertFalse(app.busy)
                    self.assertTrue((source_dir / "one.txt").is_file())
                    self.assertTrue((source_dir / "two.txt").is_file())
                    self.assertEqual(app.items[1].state, "done")
                    self.assertEqual(app.items[2].state, "done")
                    self.assertIn("处理完成", app.current_step_var.get())
            finally:
                if app is not None:
                    if app.busy:
                        root.destroy()
                    else:
                        app._on_close()
                elif root is not None:
                    root.destroy()
                logger.setLevel(old_level)
                logger.propagate = old_propagate
                for handler in list(logger.handlers):
                    if handler not in old_handlers:
                        logger.removeHandler(handler)

    def test_password_manager_can_add_edit_and_delete_multiple(self) -> None:
        try:
            import tkinter as tk
        except ImportError:
            self.skipTest("tkinter is not available")

        with tempfile.TemporaryDirectory(prefix="dlunpack-gui-pw-") as temporary:
            store = FilePasswordStore(Path(temporary) / "passwords.json")
            store.replace(["first", "second", "third"])
            root = None
            dialog = None
            try:
                try:
                    root = tk.Tk()
                except tk.TclError as exc:
                    self.skipTest(f"Tk display is not available: {exc}")
                root.withdraw()
                dialog = PasswordManagerDialog(root, store, store.load())
                dialog.withdraw()
                self.assertEqual(dialog.listbox.size(), 3)

                self.assertTrue(dialog.add_password("new"))
                self.assertEqual(
                    store.load(), ["new", "first", "second", "third"]
                )
                self.assertTrue(dialog.update_password(2, "edited"))
                self.assertEqual(
                    store.load(), ["new", "first", "edited", "third"]
                )
                self.assertTrue(dialog.delete_indices([0, 2]))
                self.assertEqual(store.load(), ["first", "third"])
                self.assertEqual(dialog.listbox.size(), 2)

                self.assertFalse(dialog.add_password("first"))
                self.assertFalse(dialog.add_password(""))
                self.assertFalse(dialog.update_password(1, "first"))
                self.assertFalse(dialog.delete_indices([99]))

                dialog.listbox.selection_set(0)
                dialog.listbox.selection_set(1)
                with patch(
                    "dlunpack.gui.messagebox.askyesno", return_value=True
                ):
                    dialog._on_delete()
                self.assertEqual(store.load(), [])
                self.assertEqual(dialog.listbox.size(), 0)
                self.assertTrue(dialog.changed)
            finally:
                if dialog is not None:
                    dialog.destroy()
                if root is not None:
                    root.destroy()

    def test_compression_dialog_creates_one_zip_per_subfolder(self) -> None:
        try:
            import tkinter as tk
        except ImportError:
            self.skipTest("tkinter is not available")

        with tempfile.TemporaryDirectory(prefix="dlunpack-gui-zip-") as temporary:
            parent = Path(temporary) / "games"
            parent.mkdir()
            for name, content in (("AAAA", b"alpha"), ("BBBB", b"beta")):
                folder = parent / name
                folder.mkdir()
                (folder / "data.txt").write_bytes(content)
            (parent / "note.txt").write_text("not a folder", encoding="utf-8")
            (parent / ".hidden").mkdir()

            root = None
            dialog = None
            try:
                try:
                    root = tk.Tk()
                except tk.TclError as exc:
                    self.skipTest(f"Tk display is not available: {exc}")
                root.withdraw()
                dialog = CompressionDialog(root)
                dialog.withdraw()
                self.assertEqual(dialog.add_child_folders(parent), 2)
                self.assertEqual(len(dialog.items), 2)
                self.assertNotIn(parent / ".hidden", dialog.path_index)

                dialog._start_compression()
                self.assertTrue(dialog.busy)
                deadline = time.monotonic() + 15

                def poll_completion() -> None:
                    if not dialog.busy or time.monotonic() > deadline:
                        root.quit()
                    else:
                        root.after(50, poll_completion)

                root.after(50, poll_completion)
                root.mainloop()

                self.assertFalse(dialog.busy)
                self.assertTrue(dialog.winfo_exists())
                for name in ("AAAA", "BBBB"):
                    zip_path = parent / f"{name}.zip"
                    self.assertTrue(zip_path.is_file())
                    with zipfile.ZipFile(zip_path) as archive:
                        names = archive.namelist()
                        self.assertIn(f"{name}/data.txt", names)
                        other = "BBBB" if name == "AAAA" else "AAAA"
                        self.assertFalse(
                            any(entry.startswith(f"{other}/") for entry in names)
                        )
                self.assertFalse((parent / ".hidden.zip").exists())
                self.assertFalse((parent / "note.txt.zip").exists())
                self.assertEqual(
                    {dialog.items[item_id].state for item_id in dialog.order},
                    {"done"},
                )
            finally:
                if dialog is not None:
                    dialog.destroy()
                if root is not None:
                    root.destroy()

    def test_file_choosers_use_and_update_last_directory(self) -> None:
        try:
            import tkinter as tk
        except ImportError:
            self.skipTest("tkinter is not available")

        with tempfile.TemporaryDirectory(prefix="dlunpack-gui-dir-") as temporary:
            base = Path(temporary)
            initial_dir = base / "initial"
            initial_dir.mkdir()
            settings_path = base / "settings.json"
            LastFolderStore(settings_path).remember(initial_dir)
            chosen_dir = base / "chosen"
            chosen_dir.mkdir()
            chosen_file = chosen_dir / "archive.zip"
            chosen_file.write_text("")
            selected_parent = base / "parent"
            selected_parent.mkdir()
            selected_folder = selected_parent / "folder"
            selected_folder.mkdir()

            logger = logging.getLogger("dlunpack")
            old_level = logger.level
            old_propagate = logger.propagate
            old_handlers = list(logger.handlers)
            app = None
            root = None
            try:
                with patch.dict(
                    os.environ,
                    {
                        "DLUNPACK_PASSWORD_STORE": str(base / "passwords.json"),
                        "DLUNPACK_SETTINGS_PATH": str(settings_path),
                    },
                ):
                    try:
                        root = tk.Tk()
                    except tk.TclError as exc:
                        self.skipTest(f"Tk display is not available: {exc}")
                    root.withdraw()
                    app = DlunpackGUI(root)

                    with patch(
                        "dlunpack.gui.filedialog.askopenfilenames",
                        return_value=(str(chosen_file),),
                    ) as ask_files:
                        with patch.object(app, "add_paths"):
                            app._choose_files()
                    self.assertEqual(
                        Path(ask_files.call_args.kwargs["initialdir"]),
                        initial_dir,
                    )
                    self.assertEqual(
                        app.directory_memory.last_folder,
                        chosen_dir,
                    )
                    self.assertEqual(
                        LastFolderStore(settings_path).last_folder,
                        chosen_dir,
                    )

                    with patch(
                        "dlunpack.gui.filedialog.askdirectory",
                        return_value=str(selected_folder),
                    ) as ask_folder:
                        with patch.object(app, "add_paths"):
                            app._choose_folder()
                    self.assertEqual(
                        Path(ask_folder.call_args.kwargs["initialdir"]),
                        chosen_dir,
                    )
                    self.assertTrue(ask_folder.call_args.kwargs["mustexist"])
                    self.assertEqual(
                        app.directory_memory.last_folder,
                        selected_parent,
                    )
            finally:
                if app is not None:
                    if app.busy:
                        root.destroy()
                    else:
                        app._on_close()
                elif root is not None:
                    root.destroy()
                logger.setLevel(old_level)
                logger.propagate = old_propagate
                for handler in list(logger.handlers):
                    if handler not in old_handlers:
                        logger.removeHandler(handler)


if __name__ == "__main__":
    unittest.main()
