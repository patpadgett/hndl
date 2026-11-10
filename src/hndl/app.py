"""The Textual application."""

from __future__ import annotations

import threading
import time

from rich.text import Text
from textual import on, work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.content import Content
from textual.message import Message
from textual.widgets import DataTable, Footer, Header, Input, Static

from hndl import inject
from hndl.filtering import describe_filter, parse_filter
from hndl.format import (
    clean_text,
    human_bytes,
    human_count,
    human_size,
    plural,
    shorten,
)
from hndl.models import Handle, ProcessRow, Snapshot
from hndl.screens import HelpScreen, KillScreen, ReleaseScreen
from hndl.source import Source

_SORT_MODES = ("io", "open", "locked", "pid", "name")
_SORT_LABELS = {
    "io": "I/O",
    "open": "open",
    "locked": "locks",
    "pid": "PID",
    "name": "name",
}


class SnapshotReady(Message):
    def __init__(self, snapshot: Snapshot) -> None:
        super().__init__()
        self.snapshot = snapshot


class SamplerFailed(Message):
    def __init__(self, error: str) -> None:
        super().__init__()
        self.error = error


class DetachFinished(Message):
    def __init__(self, pid: int, fd: int, error: str | None) -> None:
        super().__init__()
        self.pid = pid
        self.fd = fd
        self.error = error


class HndlApp(App[None]):
    CSS_PATH = "app.tcss"
    TITLE = "hndl"
    SUB_TITLE = "file handle & I/O inspector"

    BINDINGS = [
        Binding("q", "quit", "Quit", show=True),
        Binding("f,slash", "focus_filter", "Filter", show=True),
        Binding("p", "toggle_pause", "Pause", show=True),
        Binding("r,f5", "refresh_now", "Refresh", show=True),
        Binding("s", "cycle_sort", "Sort", show=True),
        Binding("i", "toggle_io_mode", "I/O mode", show=True),
        Binding("u", "detach_handle", "Detach", show=True),
        Binding("K", "kill_process", "Kill", show=True),
        Binding("question_mark", "help", "Help", show=True),
        Binding("escape", "escape", "Clear filter", show=False),
        Binding("y", "copy_path", "Copy path", show=False),
    ]

    def __init__(
        self,
        source: Source,
        *,
        interval: float = 1.0,
        initial_filter: str = "",
        io_mode: str = "disk",
    ) -> None:
        super().__init__()
        self.source = source
        self.interval = max(0.1, float(interval))
        self.filter_text = initial_filter.strip()
        self.filter_tokens = parse_filter(self.filter_text)
        self.io_mode = io_mode if io_mode in {"disk", "syscall"} else "disk"
        self.sort_mode = "io" if source.capabilities.io_available else "open"

        self.snapshot: Snapshot | None = None
        self.rows: list[ProcessRow] = []
        self.selected_pid: int | None = None
        self.last_error: str | None = None

        self._row_by_pid: dict[int, ProcessRow] = {}
        self._paused = False
        self._forced = True
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._pending_filter = self.filter_text
        self._filter_timer = None
        self._handle_pid: int | None = None
        self._sampler_worker = None

    @property
    def paused(self) -> bool:
        return self._paused

    # -- layout ---------------------------------------------------------

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        yield Static("starting…", id="status")
        yield Input(
            value=self.filter_text,
            placeholder=(
                "filter paths  ·  .db, .log, node_modules, */node_modules/*  "
                "(enter to apply)"
            ),
            id="filter",
            compact=True,
        )
        yield DataTable(id="processes")
        yield Static("Select a process to inspect its handles.", id="detail")
        yield DataTable(id="handles")
        yield Footer(show_command_palette=False)

    def on_mount(self) -> None:
        self._processes = self.query_one("#processes", DataTable)
        self._handles = self.query_one("#handles", DataTable)
        self._status = self.query_one("#status", Static)
        self._detail = self.query_one("#detail", Static)
        self._filter_input = self.query_one("#filter", Input)

        self._configure_tables()
        self._processes.focus()
        self._update_status()
        self._sampler_worker = self._sample_loop()

    def on_unmount(self) -> None:
        self._stop.set()
        self._wake.set()

    def _configure_tables(self) -> None:
        processes = self._processes
        processes.cursor_type = "row"
        processes.zebra_stripes = True
        processes.add_column(Text("PID", justify="right"), width=7, key="pid")
        processes.add_column("PROCESS", width=16, key="process")
        processes.add_column("USER", width=10, key="user")
        processes.add_column(Text("READ/s", justify="right"), width=11, key="read")
        processes.add_column(Text("WRITE/s", justify="right"), width=11, key="write")
        processes.add_column(Text("OPEN", justify="right"), width=6, key="open")
        processes.add_column(Text("LOCK", justify="right"), width=6, key="lock")
        processes.add_column("COMMAND", width=34, key="command")

        handles = self._handles
        handles.cursor_type = "row"
        handles.zebra_stripes = True
        handles.add_column(Text("FD", justify="right"), width=5, key="fd")
        handles.add_column("TYPE", width=6, key="type")
        handles.add_column("PERM", width=5, key="perm")
        handles.add_column(Text("LOCK", justify="right"), width=6, key="lock")
        handles.add_column(Text("SIZE", justify="right"), width=10, key="size")
        handles.add_column("PATH", width=95, key="path")

    # -- sampling -------------------------------------------------------

    @work(thread=True, exclusive=True, group="sampler", exit_on_error=False)
    def _sample_loop(self) -> None:
        while not self._stop.is_set():
            if self._paused and not self._forced:
                self._wake.wait(0.25)
                self._wake.clear()
                continue

            self._forced = False
            started = time.monotonic()
            try:
                snapshot = self.source.sample(
                    detail_pid=self.selected_pid,
                    filter_tokens=self.filter_tokens,
                    io_mode=self.io_mode,
                )
            except Exception as error:  # a broken source must not kill the TUI
                if self._stop.is_set():
                    break
                self.post_message(SamplerFailed(f"{type(error).__name__}: {error}"))
                self._wake.wait(max(0.5, self.interval))
                self._wake.clear()
                continue

            if self._stop.is_set():
                break
            self.post_message(SnapshotReady(snapshot))

            elapsed = time.monotonic() - started
            self._wake.wait(max(0.05, self.interval - elapsed))
            self._wake.clear()

    @on(SnapshotReady)
    def _on_snapshot_ready(self, message: SnapshotReady) -> None:
        self.last_error = None
        self.snapshot = message.snapshot
        self._apply_snapshot(message.snapshot)

    @on(SamplerFailed)
    def _on_sampler_failed(self, message: SamplerFailed) -> None:
        if message.error != self.last_error:
            self.notify(
                message.error,
                title="sampler error",
                severity="error",
                timeout=8,
                markup=False,
            )
        self.last_error = message.error
        self._update_status()

    def _apply_snapshot(self, snapshot: Snapshot) -> None:
        self.rows = self._sort_rows(list(snapshot.processes))
        self._row_by_pid = {row.pid: row for row in self.rows}

        if self.selected_pid is None or self.selected_pid not in self._row_by_pid:
            self.selected_pid = self.rows[0].pid if self.rows else None
            if self.selected_pid is not None and snapshot.detail_pid != self.selected_pid:
                self._force_sample()

        self._render_processes()
        self._render_detail()
        self._render_handles()
        self._update_status()

        if self.selected_pid is not None and snapshot.detail_pid != self.selected_pid:
            self._force_sample()

    def _sort_rows(self, rows: list[ProcessRow]) -> list[ProcessRow]:
        if self.sort_mode == "io":
            rows.sort(
                key=lambda row: (
                    row.total_bps if row.total_bps is not None else -1.0,
                    row.open_count if row.open_count is not None else -1,
                ),
                reverse=True,
            )
        elif self.sort_mode == "open":
            rows.sort(
                key=lambda row: (
                    row.open_count if row.open_count is not None else -1,
                    row.total_bps or 0.0,
                ),
                reverse=True,
            )
        elif self.sort_mode == "locked":
            rows.sort(
                key=lambda row: (row.locked_count, row.total_bps or 0.0),
                reverse=True,
            )
        elif self.sort_mode == "pid":
            rows.sort(key=lambda row: row.pid)
        elif self.sort_mode == "name":
            rows.sort(key=lambda row: row.name.casefold())
        return rows

    def _force_sample(self) -> None:
        self._forced = True
        self._wake.set()

    # -- rendering ------------------------------------------------------

    def _render_processes(self) -> None:
        table = self._processes
        table.clear()

        for row in self.rows:
            table.add_row(
                Text(str(row.pid), justify="right", style="dim"),
                Text(
                    clean_text(row.name),
                    style="bold",
                    no_wrap=True,
                    overflow="ellipsis",
                ),
                Text(
                    clean_text(row.user),
                    style="dim",
                    no_wrap=True,
                    overflow="ellipsis",
                ),
                _rate_cell(row.read_bps, "cyan"),
                _rate_cell(row.write_bps, "magenta"),
                Text(
                    human_count(row.open_count),
                    justify="right",
                    style="dim" if row.open_count is None else "",
                ),
                Text(
                    str(row.locked_count) if row.locked_count else "·",
                    justify="right",
                    style="bold yellow" if row.locked_count else "dim",
                ),
                Text(
                    shorten(clean_text(row.command) or row.name, 34),
                    style="dim",
                    no_wrap=True,
                    overflow="ellipsis",
                ),
                key=str(row.pid),
            )

        label = _SORT_LABELS[self.sort_mode]
        table.border_title = Content(f"Processes  ·  {len(self.rows)}  ·  sort {label}")
        table.border_subtitle = Content(
            f"filter: {describe_filter(self.filter_tokens)}" if self.filter_tokens else ""
        )

        if self.selected_pid is not None and table.row_count:
            try:
                index = table.get_row_index(str(self.selected_pid))
            except KeyError:
                index = 0
            table.move_cursor(row=index, scroll=True)

    def _render_detail(self) -> None:
        row = self._selected_row()
        if row is None:
            self._detail.update(
                Text("Select a process to inspect its handles.", style="dim")
            )
            return

        text = Text()
        text.append("PID ", style="dim")
        text.append(str(row.pid), style="bold")
        text.append("  ")
        text.append(clean_text(row.name), style="bold cyan")
        text.append("  ")
        text.append(clean_text(row.user), style="dim")
        text.append("  ·  ")
        text.append(shorten(clean_text(row.command) or row.name, 96))

        snapshot = self.snapshot
        if snapshot is not None and snapshot.detail_pid == row.pid:
            text.append("  ·  ", style="dim")
            text.append(f"{human_count(row.open_count)} open")
            text.append("  ·  ", style="dim")
            text.append(
                f"{row.locked_count} locked",
                style="yellow" if row.locked_count else "dim",
            )
            if snapshot.detail_error:
                text.append("  ·  ", style="dim")
                text.append(snapshot.detail_error, style="red")
        elif self._paused:
            text.append("  ·  detail paused (p to resume)", style="dim yellow")
        else:
            text.append("  ·  sampling…", style="dim")

        self._detail.update(text)

    def _render_handles(self) -> None:
        table = self._handles
        snapshot = self.snapshot

        if self.selected_pid is None:
            if self._handle_pid is not None:
                table.clear()
                self._handle_pid = None
            table.border_title = Content("Open handles")
            table.border_subtitle = Content("")
            return

        row = self._row_by_pid.get(self.selected_pid)
        title = f"Open handles  ·  PID {self.selected_pid}"
        if row is not None:
            title += f"  ·  {clean_text(row.name)}"

        if snapshot is None or snapshot.detail_pid != self.selected_pid:
            if self._handle_pid != self.selected_pid:
                table.clear()
                self._handle_pid = None
            table.border_title = Content(title + "  ·  waiting for sample")
            table.border_subtitle = Content("")
            return

        selected_fd: int | None = None
        if self._handle_pid == self.selected_pid and table.row_count:
            try:
                key = table.coordinate_to_cell_key(table.cursor_coordinate).row_key
                selected_fd = int(key.value)
            except (KeyError, ValueError, AttributeError, IndexError):
                selected_fd = None

        table.clear()
        self._handle_pid = self.selected_pid
        handles = snapshot.detail_handles

        for handle in handles:
            table.add_row(
                Text(str(handle.fd), justify="right", style="dim"),
                Text(handle.kind, style=_kind_style(handle.kind)),
                Text(handle.perm or "—", style="dim"),
                Text(
                    handle.lock_label if handle.lock else "·",
                    justify="right",
                    style="bold yellow" if handle.lock else "dim",
                ),
                Text(human_size(handle.size), justify="right", style="dim"),
                Text(
                    handle.path,
                    style="red" if handle.deleted else "",
                    no_wrap=True,
                    overflow="ellipsis",
                ),
                key=str(handle.fd),
            )

        table.border_title = Content(f"{title}  ·  {len(handles)}")
        if self.filter_tokens:
            table.border_subtitle = Content(f"filter: {describe_filter(self.filter_tokens)}")
        elif not handles:
            table.border_subtitle = Content("no accessible handles")
        else:
            table.border_subtitle = Content("")

        if selected_fd is not None:
            for index, handle in enumerate(handles):
                if handle.fd == selected_fd:
                    table.move_cursor(row=index, scroll=False)
                    return
        if handles:
            table.move_cursor(row=0, scroll=False)

    def _update_status(self) -> None:
        text = Text()

        if self.last_error:
            text.append("⚠ sampler error", style="bold red")
            text.append("  ·  ", style="dim")
            text.append(shorten(self.last_error, 130), style="red")
            self._status.update(text)
            return

        if self._paused:
            text.append("❚❚ PAUSED", style="bold yellow")
        else:
            text.append("● LIVE", style="bold green")
        text.append(f"  {self.interval:.1f}s", style="dim")
        text.append("  ·  ", style="dim")

        snapshot = self.snapshot
        if snapshot is None:
            text.append("sampling…", style="dim")
            self._status.update(text)
            return

        if snapshot.io_available:
            text.append("I/O ", style="dim")
            text.append(self.io_mode, style="bold")
            text.append("  ·  ", style="dim")
            text.append("Σ ", style="dim")
            text.append(human_bytes(snapshot.total_read_bps, rate=True), style="cyan")
            text.append(" read  ", style="dim cyan")
            text.append(human_bytes(snapshot.total_write_bps, rate=True), style="magenta")
            text.append(" write", style="dim magenta")
            text.append("  ·  ", style="dim")
        else:
            text.append("I/O unavailable", style="bold yellow")
            text.append("  ·  ", style="dim")

        text.append(plural(len(snapshot.processes), "proc"))
        text.append("  ·  ", style="dim")
        text.append(f"{human_count(snapshot.open_count)} open")
        text.append("  ·  ", style="dim")
        text.append(plural(snapshot.total_locks, "lock"))
        text.append("  ·  ", style="dim")
        text.append(f"sort {_SORT_LABELS[self.sort_mode]}", style="dim")

        if self.filter_tokens:
            text.append("  ·  filter ", style="dim")
            text.append(describe_filter(self.filter_tokens), style="bold yellow")

        if self.source.capabilities.demo:
            text.append("  ·  DEMO", style="bold magenta")

        if not snapshot.io_available:
            text.append("  ·  no /proc/<pid>/io", style="yellow")

        self._status.update(text)

    def _selected_row(self) -> ProcessRow | None:
        if self.selected_pid is None:
            return None
        return self._row_by_pid.get(self.selected_pid)

    def _selected_handle(self) -> Handle | None:
        snapshot = self.snapshot
        if (
            snapshot is None
            or snapshot.detail_pid != self.selected_pid
            or not self._handles.row_count
        ):
            return None
        try:
            key = self._handles.coordinate_to_cell_key(
                self._handles.cursor_coordinate
            ).row_key
            fd = int(key.value)
        except (KeyError, ValueError, AttributeError, IndexError):
            return None
        for handle in snapshot.detail_handles:
            if handle.fd == fd:
                return handle
        return None

    # -- events ---------------------------------------------------------

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id != "filter":
            return
        self._pending_filter = event.value
        if self._filter_timer is not None:
            self._filter_timer.stop()
        self._filter_timer = self.set_timer(0.35, self._commit_pending_filter)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id != "filter":
            return
        self._commit_filter(event.value, focus_table=True)

    def _commit_pending_filter(self) -> None:
        self._filter_timer = None
        self._commit_filter(self._pending_filter)

    def _commit_filter(self, text: str, *, focus_table: bool = False) -> None:
        if self._filter_timer is not None:
            self._filter_timer.stop()
            self._filter_timer = None
        text = text.strip()
        tokens = parse_filter(text)
        changed = text != self.filter_text or tokens != self.filter_tokens
        self.filter_text = text
        self.filter_tokens = tokens
        self._pending_filter = text
        if changed:
            self._force_sample()
            self._update_status()
        if focus_table:
            self._processes.focus()

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if event.data_table.id != "processes":
            return
        if event.row_key is None:
            return
        # Rebuilding the table emits a highlight for row 0 before we restore
        # the cursor. Ignore any event whose cursor position is already stale;
        # otherwise every refresh would bounce the selection and force samples.
        if event.cursor_row != event.data_table.cursor_row:
            return
        try:
            pid = int(event.row_key.value)
        except (TypeError, ValueError):
            return
        if pid == self.selected_pid:
            return
        self.selected_pid = pid
        self._force_sample()
        self._render_detail()

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.data_table.id == "processes":
            self._handles.focus()

    # -- actions --------------------------------------------------------

    def action_focus_filter(self) -> None:
        self._filter_input.focus()

    def action_escape(self) -> None:
        if self._filter_input.has_focus or self.filter_tokens:
            self._filter_input.value = ""
            self._commit_filter("", focus_table=True)

    def action_toggle_pause(self) -> None:
        self._paused = not self._paused
        if not self._paused:
            self._force_sample()
        self._update_status()

    def action_refresh_now(self) -> None:
        self._force_sample()

    def action_cycle_sort(self) -> None:
        index = _SORT_MODES.index(self.sort_mode)
        self.sort_mode = _SORT_MODES[(index + 1) % len(_SORT_MODES)]
        self.rows = self._sort_rows(self.rows)
        self._render_processes()
        self._update_status()

    def action_toggle_io_mode(self) -> None:
        if self.snapshot is not None and not self.snapshot.io_available:
            self.notify(
                "This kernel does not expose /proc/<pid>/io; rates are unavailable.",
                title="I/O counters unavailable",
                severity="warning",
                timeout=6,
            )
            return
        self.io_mode = "syscall" if self.io_mode == "disk" else "disk"
        self._force_sample()
        self._update_status()

    def action_copy_path(self) -> None:
        handle = self._selected_handle()
        if handle is None:
            self.notify("Select a handle first (tab to the handles table).", severity="warning")
            return
        self.copy_to_clipboard(handle.target)
        self.notify(f"Copied fd {handle.fd} path", timeout=2)

    def action_help(self) -> None:
        self.push_screen(HelpScreen())

    def action_detach_handle(self) -> None:
        capabilities = self.source.capabilities
        if capabilities.demo:
            self.notify(
                "Detach is disabled in demo mode.",
                title="demo",
                severity="warning",
                timeout=4,
            )
            return
        if not capabilities.can_detach:
            self.notify(
                "Descriptor detach is not supported on this platform.",
                title="not available",
                severity="warning",
                timeout=5,
            )
            return

        row = self._selected_row()
        handle = self._selected_handle()
        if row is None or handle is None:
            self.notify(
                "Select a handle first: tab to the handles table, then press u.",
                title="no handle selected",
                severity="warning",
                timeout=5,
            )
            return

        check = inject.preflight(row.pid, handle.fd, handle)
        self.push_screen(
            ReleaseScreen(row.pid, row.name, handle, check),
            callback=lambda confirmed: self._on_release_confirmed(
                confirmed, row.pid, handle
            ),
        )

    def _on_release_confirmed(self, confirmed: bool, pid: int, handle: Handle) -> None:
        if not confirmed:
            return
        self._run_detach(pid, handle)

    @work(thread=True, exclusive=True, group="detach", exit_on_error=False)
    def _run_detach(self, pid: int, handle: Handle) -> None:
        try:
            inject.detach_fd(pid, handle.fd, handle)
        except Exception as error:
            self.post_message(DetachFinished(pid, handle.fd, str(error)))
        else:
            self.post_message(DetachFinished(pid, handle.fd, None))

    @on(DetachFinished)
    def _on_detach_finished(self, message: DetachFinished) -> None:
        if message.error:
            self.notify(
                message.error,
                title="detach failed",
                severity="error",
                timeout=12,
                markup=False,
            )
            return
        self.notify(
            f"Closed fd {message.fd} in pid {message.pid}. Any lock held only "
            "through that descriptor is released.",
            title="descriptor detached",
            severity="information",
            timeout=6,
        )
        self._force_sample()

    def action_kill_process(self) -> None:
        if self.source.capabilities.demo:
            self.notify(
                "Kill is disabled in demo mode.",
                title="demo",
                severity="warning",
                timeout=4,
            )
            return
        row = self._selected_row()
        if row is None:
            self.notify("Select a process first.", severity="warning")
            return
        self.push_screen(
            KillScreen(row.pid, row.name, row.command),
            callback=lambda result: self._on_kill_result(result, row.pid),
        )

    def _on_kill_result(self, result: str | None, pid: int) -> None:
        if result is None:
            return
        try:
            inject.terminate_process(pid, force=result == "kill")
        except Exception as error:
            self.notify(
                str(error),
                title="kill failed",
                severity="error",
                timeout=10,
                markup=False,
            )
            return
        signal_name = "SIGKILL" if result == "kill" else "SIGTERM"
        self.notify(f"Sent {signal_name} to pid {pid}", timeout=4)
        self._force_sample()


def _rate_cell(value: float | None, color: str) -> Text:
    if value is None:
        return Text("—", justify="right", style="dim")
    return Text(
        human_bytes(value, rate=True),
        justify="right",
        style=color if value > 0 else "dim",
    )


def _kind_style(kind: str) -> str:
    return {
        "DIR": "blue",
        "SOCK": "magenta",
        "PIPE": "yellow",
        "CHR": "dim",
        "BLK": "dim",
        "ANON": "dim",
        "MEMFD": "cyan",
    }.get(kind, "")
