"""Modal screens: help, descriptor detach, and process kill confirmations."""

from __future__ import annotations

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Checkbox, Markdown, Static
from rich.text import Text

from hndl.models import Handle, Preflight

HELP_TEXT = """\
# hndl

A live view of process I/O, open descriptors, and file locks on Linux.

## Keys

| Key | Action |
| --- | --- |
| `f` / `/` | focus the path filter |
| `enter` | apply the filter |
| `esc` | clear the filter / leave the filter |
| `p` | pause automatic sampling |
| `r` / `F5` | refresh now |
| `s` | cycle sort: I/O, open, locks, PID, name |
| `i` | switch disk I/O ↔ syscall bytes |
| `u` | detach the selected descriptor (experimental) |
| `K` | kill the selected process |
| `y` | copy the selected path |
| `?` | this help |
| `tab` / `shift+tab` | move focus |
| `enter` | on a process: jump to its descriptors |
| `q` | quit |

## What the columns mean

**READ/s / WRITE/s** — in *disk* mode these are actual block-device bytes from
`/proc/<pid>/io` (`read_bytes` / `write_bytes`). A process can read a file
entirely from page cache and still show `0 B/s`.

Press `i` to use *syscall* mode: `rchar` / `wchar`, which count bytes moved by
`read(2)`/`write(2)` regardless of whether they hit the page cache.

**OPEN** — accessible file descriptors. With a filter active, this is the
number of matching descriptors.

**LOCK** — held POSIX or flock locks from `/proc/locks`, attributed by pid.
Open-file-description locks reported with pid `-1` are not attributed.

## Handle columns

**FD** — descriptor number. **TYPE** — REG, DIR, SOCK, PIPE, CHR, BLK,
FIFO, ANON, MEMFD. **PERM** — r/w/a/r+/a+/path. **LOCK** — lock mode held
on that inode (r/w/rw). **SIZE** — file size. **PATH** — target of the
descriptor; deleted files are marked red.

## Filtering

Tokens are comma-separated. Plain tokens are case-insensitive substrings;
tokens with `*`, `?`, or `[` are globs matched against the whole path:

```
.db, .log
node_modules
*/node_modules/*
```

The process list is narrowed to processes with at least one matching
descriptor, and the descriptor list shows only matches.

## Killing a process

`K` sends SIGTERM by default, or SIGKILL when chosen. hndl refuses pid 1 and
itself, and relies on the kernel's normal permission checks. This can lose
data; confirm in the dialog.

## Detaching a descriptor

`u` closes a descriptor *inside another process* by injecting one `close(2)`
syscall with ptrace. It is the only way to release a POSIX/flock lock that a
process is holding without terminating it.

There is no undo. The process may crash, lose buffered data, or close the wrong
resource if it reused the descriptor. hndl freezes every thread, verifies the
inode immediately before injecting, restores the instruction and registers, and
requires an explicit confirmation checkbox.

Limits: x86-64 only, Linux only, and `kernel.yama.ptrace_scope=1` blocks
non-descendants (run hndl as root or launch the target as a child). If the
process duplicated the descriptor, closing one copy does not release the
lock. A detach is not an unmount; it only releases one descriptor.

## I/O availability

Rates need `/proc/<pid>/io`. Some kernels (including many WSL2 builds) compile
out task I/O accounting, in which case hndl still shows descriptors and locks,
with a warning in the status line. Run `hndl --demo` to explore the interface.
"""


class HelpScreen(ModalScreen[None]):
    BINDINGS = [
        Binding("escape,q,question_mark,enter", "close", "Close", show=False),
    ]

    def compose(self) -> ComposeResult:
        with Vertical(id="help-dialog", classes="dialog"):
            yield Static("hndl · help", classes="dialog-title")
            with VerticalScroll(id="help-scroll"):
                yield Markdown(HELP_TEXT)
            yield Static("esc / q to close", classes="hint")

    def action_close(self) -> None:
        self.dismiss(None)


class ReleaseScreen(ModalScreen[bool]):
    """Explicit confirmation before injecting close(fd) into a process."""

    BINDINGS = [
        Binding("escape,q", "cancel", "Cancel", show=False),
    ]

    def __init__(self, pid: int, name: str, handle: Handle, check: Preflight) -> None:
        super().__init__()
        self.pid = pid
        self.process_name = name
        self.handle = handle
        self.check = check

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog danger-dialog"):
            yield Static("Detach file descriptor?", classes="dialog-title")
            yield Static(
                Text.assemble(
                    ("PID ", "dim"),
                    (str(self.pid), "bold"),
                    ("  ", ""),
                    (self.process_name, "bold cyan"),
                    ("  fd ", "dim"),
                    (str(self.handle.fd), "bold"),
                    ("  ", ""),
                    (self.handle.kind, "dim"),
                    ("  ", ""),
                    (self.handle.perm or "?", "dim"),
                ),
                classes="meta",
            )
            yield Static(Text(self.handle.path), classes="path")
            yield Static(
                "Closing this descriptor can corrupt data or crash the process. "
                "There is no undo.",
                classes="danger",
            )

            if self.check.warnings:
                warning_lines = "\n".join(f"• {warning}" for warning in self.check.warnings)
                yield Static(warning_lines, classes="warning-list")

            if not self.check.ok:
                yield Static(f"Refused: {self.check.reason}", classes="reason")
                with Horizontal(classes="buttons"):
                    yield Button("Close", id="cancel", variant="default")
                return

            yield Checkbox(
                "I understand and want to close this descriptor",
                id="ack",
            )
            with Horizontal(classes="buttons"):
                yield Button("Cancel", id="cancel", variant="default")
                yield Button("Detach fd", id="release-ok", variant="error", disabled=True)

    def on_mount(self) -> None:
        if self.check.ok:
            self.query_one("#ack", Checkbox).focus()

    def on_checkbox_changed(self, event: Checkbox.Changed) -> None:
        if event.checkbox.id == "ack":
            self.query_one("#release-ok", Button).disabled = not event.value

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "cancel":
            self.dismiss(False)
        elif event.button.id == "release-ok":
            self.dismiss(True)

    def action_cancel(self) -> None:
        self.dismiss(False)


class KillScreen(ModalScreen[str | None]):
    """Confirmation for SIGTERM / SIGKILL."""

    BINDINGS = [
        Binding("escape,q", "cancel", "Cancel", show=False),
    ]

    def __init__(self, pid: int, name: str, command: str) -> None:
        super().__init__()
        self.pid = pid
        self.process_name = name
        self.command = command

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog danger-dialog"):
            yield Static(f"Kill process {self.pid}?", classes="dialog-title")
            yield Static(
                Text.assemble(
                    (self.process_name, "bold cyan"),
                    ("  ", ""),
                    (self.command[:160], "dim"),
                ),
                classes="meta",
            )
            yield Static(
                "SIGTERM asks the process to exit and is the safer choice. "
                "SIGKILL cannot be caught, blocked, or cleaned up.",
                classes="warning-list",
            )
            yield Checkbox("I understand that this can lose data", id="ack")
            with Horizontal(classes="buttons"):
                yield Button("Cancel", id="cancel", variant="default")
                yield Button("SIGTERM", id="term", variant="warning", disabled=True)
                yield Button("SIGKILL", id="kill", variant="error", disabled=True)

    def on_mount(self) -> None:
        self.query_one("#ack", Checkbox).focus()

    def on_checkbox_changed(self, event: Checkbox.Changed) -> None:
        if event.checkbox.id != "ack":
            return
        for button_id in ("#term", "#kill"):
            self.query_one(button_id, Button).disabled = not event.value

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "cancel":
            self.dismiss(None)
        elif event.button.id == "term":
            self.dismiss("term")
        elif event.button.id == "kill":
            self.dismiss("kill")

    def action_cancel(self) -> None:
        self.dismiss(None)
