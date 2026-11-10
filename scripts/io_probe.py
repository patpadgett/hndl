#!/usr/bin/env python3
"""Prototype: stream per-process read/write bytes with psutil.

This is the small exploratory script used before building the TUI.  The real
hndl sampler reads procfs directly (see ``src/hndl/procfs.py``), but this is a
compact way to verify that the numbers behave the way you expect on a given
machine.

Usage examples::

    python scripts/io_probe.py
    python scripts/io_probe.py --interval 0.5 --top 10
    python scripts/io_probe.py --pid 1234
    python scripts/io_probe.py --count 3

Notes:
- ``Process.io_counters()`` reads ``/proc/<pid>/io`` on Linux.  psutil only
  defines that method when ``/proc/self/io`` exists at import time, so kernels
  without task I/O accounting (notably WSL2 builds) cannot provide per-process
  rates at all.  The script explains this and falls back to system-wide disk
  counters when possible.
- Counters are per process, not per file.  Per-file attribution needs eBPF or
  fanotify.
"""

from __future__ import annotations

import argparse
import os
import sys
import time
from dataclasses import dataclass

try:
    import psutil
except ImportError:  # pragma: no cover - dev-only helper
    sys.exit("io_probe needs psutil: pip install psutil")


@dataclass
class Sample:
    pid: int
    name: str
    create_time: float
    read_bytes: int
    write_bytes: int
    rchar: int
    wchar: int


def counters_for(proc: "psutil.Process") -> tuple[int, int, int, int] | None:
    """Return (read_bytes, write_bytes, rchar, wchar) or None.

    Missing /proc/<pid>/io, permission errors, and a psutil build without
    io_counters are all treated as "no data" rather than zero.
    """
    try:
        counters = proc.io_counters()
    except AttributeError:
        return None
    except (psutil.AccessDenied, psutil.NoSuchProcess):
        return None
    except (FileNotFoundError, ProcessLookupError):
        return None
    except OSError:
        return None

    return (
        int(getattr(counters, "read_bytes", 0)),
        int(getattr(counters, "write_bytes", 0)),
        int(getattr(counters, "rchar", 0)),
        int(getattr(counters, "wchar", 0)),
    )


def name_for(proc: "psutil.Process") -> str:
    try:
        return proc.name()
    except (psutil.AccessDenied, psutil.NoSuchProcess):
        return "?"


def collect(pid: int | None = None) -> dict[int, Sample]:
    samples: dict[int, Sample] = {}
    if pid is not None:
        try:
            iterator = [psutil.Process(pid)]
        except psutil.NoSuchProcess:
            return samples
    else:
        iterator = psutil.process_iter()
    for proc in iterator:
        try:
            info = proc.as_dict(attrs=["pid", "create_time"])
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
        values = counters_for(proc)
        if values is None:
            continue
        samples[info["pid"]] = Sample(
            pid=info["pid"],
            name=name_for(proc),
            create_time=float(info["create_time"] or 0.0),
            read_bytes=values[0],
            write_bytes=values[1],
            rchar=values[2],
            wchar=values[3],
        )
    return samples


def human_rate(value: float | None) -> str:
    if value is None:
        return "—"
    units = ("B/s", "kB/s", "MB/s", "GB/s", "TB/s")
    amount = float(value)
    index = 0
    while amount >= 1024 and index < len(units) - 1:
        amount /= 1024
        index += 1
    digits = 0 if index == 0 else 1
    return f"{amount:.{digits}f} {units[index]}"


def tick(
    previous: dict[int, Sample],
    current: dict[int, Sample],
    elapsed: float,
) -> list[tuple[int, str, str, str, str, str]]:
    rows: list[tuple[int, str, str, str, str, str]] = []
    for pid, sample in current.items():
        old = previous.get(pid)
        if old is None or old.create_time != sample.create_time or elapsed <= 0:
            disk_read = disk_write = sys_read = sys_write = None
        else:
            disk_read = max(0.0, (sample.read_bytes - old.read_bytes) / elapsed)
            disk_write = max(0.0, (sample.write_bytes - old.write_bytes) / elapsed)
            sys_read = max(0.0, (sample.rchar - old.rchar) / elapsed)
            sys_write = max(0.0, (sample.wchar - old.wchar) / elapsed)
        rows.append(
            (
                pid,
                sample.name,
                human_rate(disk_read),
                human_rate(disk_write),
                human_rate(sys_read),
                human_rate(sys_write),
            )
        )
    rows.sort(
        key=lambda row: (
            _rate_value(row[2]) + _rate_value(row[3]),
            _rate_value(row[4]) + _rate_value(row[5]),
        ),
        reverse=True,
    )
    return rows


def _rate_value(text: str) -> float:
    if text == "—":
        return -1.0
    number, unit = text.split()
    multipliers = {"B/s": 1.0, "kB/s": 1024.0, "MB/s": 1024.0**2, "GB/s": 1024.0**3, "TB/s": 1024.0**4}
    return float(number) * multipliers[unit]


def print_rows(rows: list[tuple[int, str, str, str, str, str]], top: int) -> None:
    header = f"{'PID':>7}  {'PROCESS':<18} {'DISK R/s':>10} {'DISK W/s':>10} {'SYS R/s':>10} {'SYS W/s':>10}"
    print(header)
    print("-" * len(header))
    for pid, name, dread, dwrite, sread, swrite in rows[:top]:
        print(f"{pid:>7}  {name[:18]:<18} {dread:>10} {dwrite:>10} {sread:>10} {swrite:>10}")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--interval", type=float, default=1.0, metavar="SECONDS")
    parser.add_argument("--top", type=int, default=15, metavar="N")
    parser.add_argument("--pid", type=int, default=None, help="watch one process")
    parser.add_argument(
        "--count",
        type=int,
        default=0,
        metavar="N",
        help="stop after N samples (default: run until interrupted)",
    )
    args = parser.parse_args(argv)
    if args.interval <= 0:
        parser.error("--interval must be greater than zero")
    if args.top <= 0:
        parser.error("--top must be greater than zero")
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)

    if not os.path.exists("/proc/self/io"):
        print(
            "Per-process I/O counters are unavailable: this kernel does not "
            "expose /proc/<pid>/io (task I/O accounting is disabled), so psutil "
            "does not define Process.io_counters() here.",
            file=sys.stderr,
        )
        print(
            "This is a kernel build limitation, not a psutil version issue. "
            "hndl itself degrades to descriptors and locks in this case.\n",
            file=sys.stderr,
        )
        if hasattr(psutil, "disk_io_counters"):
            print("Falling back to system-wide disk counters.\n", file=sys.stderr)
            return system_fallback(args)
        return 2

    if not hasattr(psutil.Process, "io_counters"):
        print(
            f"psutil {psutil.__version__} has no Process.io_counters(); "
            "install psutil >= 5.9.",
            file=sys.stderr,
        )
        return 2

    previous: dict[int, Sample] = {}
    measurements = 0
    last_time: float | None = None
    try:
        while True:
            current = collect(args.pid)
            now = time.monotonic()
            elapsed = args.interval if last_time is None else max(0.0, now - last_time)
            if previous:
                rows = tick(previous, current, elapsed)
                print(
                    f"hndl io probe · {len(current)} processes with counters · "
                    f"interval {elapsed:.2f}s"
                )
                if not current:
                    print("(no processes exposed I/O counters)")
                print_rows(rows, args.top)
                print()
                measurements += 1
            else:
                print(
                    f"baseline: {len(current)} processes with I/O counters; "
                    f"sampling every {args.interval:.2f}s\n"
                )
            previous = current
            last_time = now
            if args.count and measurements >= args.count:
                break
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\nstopped")
    return 0


def system_fallback(args: argparse.Namespace) -> int:
    """Show system-wide disk throughput when per-process counters are absent."""
    if args.pid is not None:
        print("(--pid is ignored in the system-wide fallback.)", file=sys.stderr)
    previous = psutil.disk_io_counters()
    if previous is None:
        print("No disk counters are available either.", file=sys.stderr)
        return 2

    ticks = 0
    print(f"system disk · interval {args.interval:.2f}s")
    try:
        while True:
            time.sleep(args.interval)
            current = psutil.disk_io_counters()
            if current is None:
                print("disk counters disappeared", file=sys.stderr)
                return 2
            read_rate = max(0.0, (current.read_bytes - previous.read_bytes) / args.interval)
            write_rate = max(0.0, (current.write_bytes - previous.write_bytes) / args.interval)
            read_ops = max(0, current.read_count - previous.read_count)
            write_ops = max(0, current.write_count - previous.write_count)
            print(
                f"read {human_rate(read_rate):>10}  write {human_rate(write_rate):>10}  "
                f"({read_ops} reads, {write_ops} writes in the last interval)"
            )
            previous = current
            ticks += 1
            if args.count and ticks >= args.count:
                break
    except KeyboardInterrupt:
        print("\nstopped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
