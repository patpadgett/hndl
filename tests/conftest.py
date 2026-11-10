"""Shared test fixtures, including a synthetic procfs tree."""

from __future__ import annotations

import os
import pwd
from pathlib import Path
from types import SimpleNamespace

import pytest


def proc_stat(pid: int, comm: str, *, ppid: int = 1, state: str = "S", start_time: int = 12345) -> str:
    fields = ["0"] * 40
    fields[0] = state
    fields[1] = str(ppid)
    fields[19] = str(start_time)
    return f"{pid} ({comm}) " + " ".join(fields) + "\n"


def add_process(
    root: Path,
    pid: int,
    comm: str,
    argv: list[str],
    *,
    ppid: int = 1,
    fds: tuple[tuple[int, str, int, int], ...] = (),
    io: str | None = None,
    start_time: int = 12345,
    fd_mode: int | None = None,
) -> Path:
    process = root / str(pid)
    process.mkdir()
    (process / "stat").write_text(
        proc_stat(pid, comm, ppid=ppid, start_time=start_time),
        encoding="utf-8",
    )
    (process / "comm").write_text(comm + "\n", encoding="utf-8")
    (process / "cmdline").write_bytes(
        b"\0".join(arg.encode() for arg in argv) + (b"\0" if argv else b"")
    )
    (process / "fd").mkdir()
    (process / "fdinfo").mkdir()
    for fd, target, flags, pos in fds:
        os.symlink(target, process / "fd" / str(fd))
        (process / "fdinfo" / str(fd)).write_text(
            f"pos:\t{pos}\nflags:\t{flags:o}\n",
            encoding="ascii",
        )
    if io is not None:
        (process / "io").write_text(io, encoding="ascii")
    if fd_mode is not None:
        (process / "fd").chmod(fd_mode)
    return process


class Tick:
    """A monotonic clock that advances one second per sample."""

    def __init__(self, start: float = 100.0) -> None:
        self.value = start

    def __call__(self) -> float:
        value = self.value
        self.value += 1.0
        return value


@pytest.fixture
def fake_proc(tmp_path: Path):
    files = tmp_path / "files"
    files.mkdir()
    app_log = files / "app.log"
    app_log.write_text("a line of log\n", encoding="utf-8")
    database = files / "metrics.db"
    database.write_text("SQLite format 3\0", encoding="utf-8")
    node_module = files / "node_modules" / "pkg" / "index.js"
    node_module.parent.mkdir(parents=True)
    node_module.write_text("export default 1;\n", encoding="utf-8")

    root = tmp_path / "proc"
    root.mkdir()

    add_process(
        root,
        1000,
        "fakeapp",
        ["/usr/bin/fakeapp", "--serve"],
        fds=(
            (3, str(app_log), os.O_RDWR | os.O_APPEND, 128),
            (4, "socket:[123]", os.O_RDWR, 0),
            (5, str(database), os.O_RDWR, 0),
            (6, str(node_module), os.O_RDONLY, 0),
        ),
        io=(
            "rchar: 10000\n"
            "wchar: 20000\n"
            "syscr: 10\n"
            "syscw: 20\n"
            "read_bytes: 1000\n"
            "write_bytes: 2000\n"
        ),
    )
    add_process(
        root,
        2000,
        "node",
        ["node", "server.js"],
        ppid=1000,
        fds=((18, str(node_module), os.O_RDONLY, 0),),
        io=(
            "rchar: 500\n"
            "wchar: 250\n"
            "read_bytes: 0\n"
            "write_bytes: 0\n"
        ),
    )
    add_process(
        root,
        50,
        "kworker/0:1",
        [],
        ppid=2,
    )
    add_process(
        root,
        3000,
        "secret",
        ["/usr/sbin/secret"],
        fds=((3, str(app_log), os.O_RDONLY, 0),),
        fd_mode=0,
    )

    db_stat = database.stat()
    lock_line = (
        f"1: POSIX ADVISORY WRITE 1000 "
        f"{os.major(db_stat.st_dev):02x}:{os.minor(db_stat.st_dev):02x}:{db_stat.st_ino} 0 EOF\n"
    )
    (root / "locks").write_text(lock_line, encoding="ascii")

    user = pwd.getpwuid(os.getuid()).pw_name
    yield SimpleNamespace(
        root=root,
        app_log=app_log,
        database=database,
        node_module=node_module,
        user=user,
    )

    try:
        (root / "3000" / "fd").chmod(0o700)
    except OSError:
        pass
