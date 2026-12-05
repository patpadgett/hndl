# hndl

A live process file-system and I/O inspector for Linux, in the spirit of
`htop` for file descriptors.

![hndl showing processes, open handles, and file locks](docs/hndl.svg)

hndl shows which processes are reading and writing, every descriptor they
hold open, and which files are locked — then lets you filter by path, inspect
the exact inode, and (experimentally) detach a descriptor without restarting
the process.

> Status: 0.1.0. Monitoring, filtering, and detach are functional; see
> [Limitations](#limitations) before relying on it. Press `?` in the app for
> the full key map ([help screenshot](docs/hndl-help.svg)).

## Features

- **Live I/O rates** per process, sampled from `/proc/<pid>/io`.
- **Open descriptor inventory** with type, access mode, size, inode, and
  deleted-file markers.
- **File lock attribution** from `/proc/locks` for POSIX and `flock` locks.
- **Path filters** such as `.db`, `.log`, `node_modules`, or
  `*/node_modules/*`.
- **htop-style navigation** with pause, sort, and manual refresh.
- **Descriptor detach** (experimental): inject `close(fd)` with ptrace to
  release a lock without killing the process.
- **Process termination** from the TUI: SIGTERM or SIGKILL, with a
  confirmation dialog.
- **Demo mode** for screenshots and exploring the interface without touching
  live processes: `hndl --demo`.
- **`--once`** for a non-interactive snapshot.

## Install

hndl needs Python 3.10+ and Linux.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

For development:

```bash
pip install -e ".[dev]"
pytest
```

Run it:

```bash
hndl                                  # live TUI
hndl --filter .db                     # only paths containing ".db"
hndl --filter '*/node_modules/*' --interval 0.5
hndl --demo                           # fake data, safe for screenshots
hndl --once --filter node_modules     # print one snapshot and exit
```

| Option | Meaning |
| --- | --- |
| `--interval SECONDS` | sampling period (default `1.0`) |
| `--filter TOKENS` | initial path filter; comma-separated |
| `--io-mode disk\|syscall` | block-device bytes (default) or all `read`/`write` bytes |
| `--all` | include kernel threads |
| `--demo` | deterministic fake data; detach and kill are disabled |
| `--once` | non-interactive table instead of the TUI |
| `--version` | print the version and exit |
## Keys

| Key | Action |
| --- | --- |
| `f` / `/` | focus the path filter |
| `enter` | apply the filter / jump to a process's descriptors |
| `esc` | clear the filter / leave the filter |
| `p` | pause automatic sampling |
| `r` / `F5` | refresh now |
| `s` | cycle sort: I/O, open, locks, PID, name |
| `i` | switch disk I/O ↔ syscall bytes |
| `u` | detach the selected descriptor |
| `K` | kill the selected process |
| `y` | copy the selected path |
| `?` | help |
| `q` | quit |
| `tab` / `shift+tab` | move focus between filter, process table, and descriptor table |

`tab` moves between the filter, process table, and descriptor table.
`enter` on a process jumps to its descriptors.

## How it works

- Process identity comes from `/proc/<pid>/stat`, `/proc/<pid>/status`, and
  `/proc/<pid>/cmdline`.
- Descriptors come from `/proc/<pid>/fd` and `/proc/<pid>/fdinfo`, including
  access flags and inode numbers.
- Locks come from `/proc/locks`; device numbers are matched against
  `stat(2)` values to label the exact descriptor.
- I/O rates are deltas of `read_bytes`/`write_bytes` (disk mode) or
  `rchar`/`wchar` (syscall mode) between samples.
- Detach is a single injected `close(2)` via ptrace on x86-64, with all
  threads frozen and the original instruction and registers restored.

The production path uses direct procfs readers rather than `psutil`: it is the
same kernel data, needs no dependency, exposes `rchar`/`wchar`, and lets the
scanner run against a fake `/proc` in tests. `scripts/io_probe.py` is the
small `psutil` prototype used to explore the data before building the TUI. On
kernels without `/proc/<pid>/io` it explains the limitation and falls back to
system-wide disk counters.

## Limitations

- **Linux only.** Descriptors and locks are procfs concepts.
- **I/O counters can be absent.** Kernels built without task I/O accounting
  (notably many WSL2 kernels) do not expose `/proc/<pid>/io`; hndl then shows
  descriptors and locks with rates marked unavailable.
- **Per-file throughput is not available yet.** `/proc/<pid>/io` is
  per-process. Per-file attribution needs eBPF or fanotify; that is the next
  major backend.
- **Permissions.** Other users' fd tables require root (or equivalent
  ptrace access). hndl shows what it can read and labels the rest.
- **Lock coverage.** `OFDLCK` entries with pid `-1` are not attributed.
- **Detach is experimental and x86-64 only.** `kernel.yama.ptrace_scope=1`
  blocks attaching to non-descendants unless hndl runs as root. Even with
  access, hndl freezes every thread and races against descriptor reuse;
  close the wrong resource and the process can corrupt data. Closing a
  descriptor is not the same as unmounting a filesystem.
- **Kill is subject to normal signals permissions.** hndl refuses pid 1 and
  itself, but otherwise relies on the kernel's uid checks.
- **No per-file read/write event stream yet.** The handle panel shows what is
  open and locked, not a timestamped event feed.

## Development

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/pytest
.venv/bin/hndl --demo
```

The test suite includes a fake procfs tree, Textual pilot tests for the
tables and modals, and ptrace integration tests that spawn locked child
processes (skipped outside Linux/x86-64 or when ptrace is denied).

Regenerate the screenshots after UI changes:

```bash
.venv/bin/python scripts/screenshot.py
```

That writes `docs/hndl.svg` and `docs/hndl-help.svg` from the demo source
using Textual's headless driver, so no TTY is required.

## Roadmap

- eBPF backend for per-file read/write attribution (pid → path → bytes).
- fanotify event stream for a "recent activity" pane.
- cgroup/container grouping.
- Mount awareness and guided unmount.
- aarch64 detach.

## License

MIT. See `LICENSE`.
