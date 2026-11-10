#!/usr/bin/env python3
"""Generate the README screenshots from the deterministic demo source.

The app is driven headlessly through Textual's test pilot, then exported as
SVG.  No terminal, TTY, or X server is required.

Usage::

    python scripts/screenshot.py
    python scripts/screenshot.py --out docs/hndl.svg --size 140x44
"""

from __future__ import annotations

import argparse
import asyncio
from pathlib import Path

from textual.widgets import DataTable

from hndl.app import HndlApp
from hndl.source import DemoSource

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUT = ROOT / "docs" / "hndl.svg"
DEFAULT_HELP_OUT = ROOT / "docs" / "hndl-help.svg"


def parse_size(text: str) -> tuple[int, int]:
    try:
        width, height = (int(part) for part in text.lower().split("x", 1))
    except ValueError as exc:
        raise argparse.ArgumentTypeError("expected WIDTHxHEIGHT, e.g. 140x44") from exc
    if width < 60 or height < 20:
        raise argparse.ArgumentTypeError("use at least 60x20 so the layout is legible")
    return width, height


def select_pid(app: HndlApp, pid: int) -> None:
    table = app.query_one("#processes", DataTable)
    for index in range(table.row_count):
        key = table.coordinate_to_cell_key((index, 0)).row_key.value
        if key == str(pid):
            table.move_cursor(row=index)
            return
    raise SystemExit(f"pid {pid} is not in the demo table")


async def capture(
    out: Path, help_out: Path | None, size: tuple[int, int], pid: int
) -> None:
    app = HndlApp(DemoSource(), interval=30.0)
    async with app.run_test(size=size) as pilot:
        await pilot.pause(0.6)
        select_pid(app, pid)
        # A forced sample fills the descriptor panel for the new selection.
        await pilot.pause(0.7)

        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(
            app.export_screenshot(title="hndl — demo"),
            encoding="utf-8",
        )
        print(f"wrote {out} ({out.stat().st_size:,} bytes)")

        if help_out is None:
            return
        await pilot.press("question_mark")
        await pilot.pause(0.4)
        help_out.write_text(
            app.export_screenshot(title="hndl — help"),
            encoding="utf-8",
        )
        print(f"wrote {help_out} ({help_out.stat().st_size:,} bytes)")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="main screenshot path")
    parser.add_argument(
        "--help-out",
        type=Path,
        default=DEFAULT_HELP_OUT,
        help="help screen screenshot path",
    )
    parser.add_argument(
        "--size",
        type=parse_size,
        default=(140, 44),
        metavar="WxH",
        help="terminal size for the capture (default: 140x44)",
    )
    parser.add_argument(
        "--pid",
        type=int,
        default=12450,
        help="demo pid to select (default: 12450, postgres with locks)",
    )
    parser.add_argument(
        "--no-help",
        action="store_true",
        help="skip the help-screen capture",
    )
    args = parser.parse_args()

    help_out = None if args.no_help else args.help_out
    asyncio.run(capture(args.out, help_out, args.size, args.pid))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
