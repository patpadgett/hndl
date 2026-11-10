"""Command-line entry point."""

from __future__ import annotations

import argparse
import sys
import time

from rich.console import Console
from rich.table import Table
from rich.text import Text
from rich import box

from hndl import __version__
from hndl.app import HndlApp
from hndl.filtering import parse_filter
from hndl.format import clean_text, human_bytes, human_count, plural, shorten
from hndl.source import DemoSource, ProcfsSource, Source


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hndl",
        description="A live process file-system and I/O inspector for Linux.",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=1.0,
        metavar="SECONDS",
        help="refresh interval in seconds (default: 1.0)",
    )
    parser.add_argument(
        "--filter",
        default="",
        metavar="TOKENS",
        help="initial path filter, e.g. '.db, .log' or 'node_modules'",
    )
    parser.add_argument(
        "--io-mode",
        choices=("disk", "syscall"),
        default="disk",
        help="disk bytes (default) or all read/write syscall bytes",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="use fake data; detach and kill are disabled",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="include kernel threads (hidden by default)",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="print one snapshot and exit instead of starting the TUI",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"hndl {__version__}",
    )
    return parser


def _make_source(args: argparse.Namespace) -> Source:
    if args.demo:
        return DemoSource()
    return ProcfsSource(show_kernel_threads=args.all)


def _print_once(source: Source, args: argparse.Namespace) -> int:
    console = Console()
    tokens = parse_filter(args.filter)
    snapshot = source.sample(io_mode=args.io_mode, filter_tokens=tokens)
    if not args.demo and source.capabilities.io_available:
        time.sleep(0.6)
        snapshot = source.sample(io_mode=args.io_mode, filter_tokens=tokens)

    rows = list(snapshot.processes)

    if snapshot.io_available:
        rows.sort(key=lambda row: (row.total_bps or 0.0, row.open_count or 0), reverse=True)
    else:
        rows.sort(key=lambda row: (row.open_count or 0, row.total_bps or 0.0), reverse=True)

    title = "hndl"
    if args.demo:
        title += "  (demo)"
    if args.filter:
        title += f"  ·  filter: {clean_text(args.filter)}"
    console.print(Text(title, style="bold"))
    if not snapshot.io_available:
        console.print(
            "[yellow]I/O counters unavailable on this kernel: "
            "/proc/<pid>/io is missing. Showing descriptors and locks only.[/]"
        )

    # Keep the non-interactive table readable on narrow terminals: the user
    # and command columns are the first to go, rather than squeezing every
    # column into an ellipsis.
    show_user = console.width >= 120
    show_command = console.width >= 92
    base_width = 57 + (10 if show_user else 0)
    column_count = 6 + (1 if show_user else 0) + (1 if show_command else 0)
    overhead = 2 * column_count + 1
    command_width = max(18, min(60, console.width - base_width - overhead))

    table = Table(box=box.SIMPLE_HEAD, expand=False, pad_edge=False)
    table.add_column("PID", width=7, justify="right", no_wrap=True)
    table.add_column("PROCESS", width=16, no_wrap=True, overflow="ellipsis")
    if show_user:
        table.add_column("USER", width=10, no_wrap=True, overflow="ellipsis")
    table.add_column("READ/s", width=11, justify="right", no_wrap=True)
    table.add_column("WRITE/s", width=11, justify="right", no_wrap=True)
    table.add_column("OPEN", width=6, justify="right", no_wrap=True)
    table.add_column("LOCK", width=6, justify="right", no_wrap=True)
    if show_command:
        table.add_column(
            "COMMAND",
            width=command_width,
            no_wrap=True,
            overflow="ellipsis",
        )

    for row in rows:
        cells = [str(row.pid), clean_text(row.name)]
        if show_user:
            cells.append(clean_text(row.user))
        cells.extend(
            [
                human_bytes(row.read_bps, rate=True),
                human_bytes(row.write_bps, rate=True),
                human_count(row.open_count),
                str(row.locked_count),
            ]
        )
        if show_command:
            cells.append(shorten(clean_text(row.command) or row.name, command_width))
        table.add_row(*cells)

    if rows:
        console.print(table)
    else:
        console.print("[dim]No matching processes.[/dim]")
    console.print(
        f"[dim]{plural(len(rows), 'process', 'processes')} · "
        f"{plural(snapshot.open_count, 'open descriptor')} · "
        f"{plural(snapshot.total_locks, 'lock')} · "
        f"scan {snapshot.duration_ms:.0f} ms[/dim]"
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.interval <= 0:
        parser.error("--interval must be greater than zero")

    try:
        source = _make_source(args)
    except Exception as error:
        print(f"hndl: {error}", file=sys.stderr)
        return 1

    if args.once:
        return _print_once(source, args)

    app = HndlApp(
        source,
        interval=args.interval,
        initial_filter=args.filter,
        io_mode=args.io_mode,
    )
    app.run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
