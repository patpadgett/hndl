from __future__ import annotations

import os
from pathlib import Path

import pytest

from hndl.source import ProcfsSource


class Clock:
    def __init__(self, start: float = 100.0) -> None:
        self.value = start

    def __call__(self) -> float:
        value = self.value
        self.value += 1.0
        return value


def _row(snapshot, pid: int):
    return next(row for row in snapshot.processes if row.pid == pid)


def _rewrite_io(root: Path, pid: int, *, rchar: int, wchar: int, read_bytes: int, write_bytes: int) -> None:
    (root / str(pid) / "io").write_text(
        f"rchar: {rchar}\n"
        f"wchar: {wchar}\n"
        f"syscr: 10\n"
        f"syscw: 20\n"
        f"read_bytes: {read_bytes}\n"
        f"write_bytes: {write_bytes}\n",
        encoding="ascii",
    )


def test_procfs_source_baseline_rates_and_detail(fake_proc) -> None:
    source = ProcfsSource(str(fake_proc.root), io_available=True, clock=Clock())

    snapshot = source.sample(detail_pid=1000)
    assert {row.pid for row in snapshot.processes} == {1000, 2000, 3000}
    assert snapshot.total_locks == 1
    assert snapshot.io_available is True

    app = _row(snapshot, 1000)
    assert app.name == "fakeapp"
    assert app.user == fake_proc.user
    assert app.open_count == 4
    assert app.locked_count == 1
    assert app.read_bps is None  # first sample establishes a baseline
    assert "fakeapp --serve" in app.command

    assert snapshot.detail_pid == 1000
    assert snapshot.detail_error is None
    handles = {handle.fd: handle for handle in snapshot.detail_handles}
    assert set(handles) == {3, 4, 5, 6}
    assert handles[3].kind == "REG"
    assert handles[3].perm == "a+"
    assert handles[3].size == fake_proc.app_log.stat().st_size
    assert handles[4].kind == "SOCK"
    assert handles[5].lock == "w"
    assert handles[5].inode == fake_proc.database.stat().st_ino
    assert handles[6].perm == "r"

    _rewrite_io(
        fake_proc.root,
        1000,
        rchar=11000,
        wchar=23000,
        read_bytes=3048,
        write_bytes=5024,
    )
    snapshot = source.sample(detail_pid=1000)
    app = _row(snapshot, 1000)
    assert app.read_bps == pytest.approx(2048.0)
    assert app.write_bps == pytest.approx(3024.0)

    # A third sample in syscall mode sees the delta since the previous baseline.
    _rewrite_io(
        fake_proc.root,
        1000,
        rchar=12000,
        wchar=25000,
        read_bytes=3048,
        write_bytes=5024,
    )
    snapshot = source.sample(detail_pid=1000, io_mode="syscall")
    app = _row(snapshot, 1000)
    assert app.read_bps == pytest.approx(1000.0)
    assert app.write_bps == pytest.approx(2000.0)
    assert snapshot.io_mode == "syscall"


def test_filter_narrows_processes_and_detail(fake_proc) -> None:
    source = ProcfsSource(str(fake_proc.root), io_available=True, clock=Clock())

    snapshot = source.sample(detail_pid=1000, filter_tokens=(".db",))
    assert [row.pid for row in snapshot.processes] == [1000]
    row = snapshot.processes[0]
    assert row.open_count == 1
    assert row.locked_count == 1
    assert [handle.fd for handle in snapshot.detail_handles] == [5]

    snapshot = source.sample(detail_pid=2000, filter_tokens=("node_modules",))
    assert {row.pid for row in snapshot.processes} == {1000, 2000}
    assert {handle.fd for handle in snapshot.detail_handles} == {18}

    snapshot = source.sample(detail_pid=1000, filter_tokens=("does-not-exist",))
    assert snapshot.processes == ()
    assert snapshot.detail_error == "not visible under the current filter"


def test_permission_denied_fd_table(fake_proc) -> None:
    if os.geteuid() == 0:
        pytest.skip("root bypasses directory permissions")

    source = ProcfsSource(str(fake_proc.root), io_available=True, clock=Clock())
    snapshot = source.sample(detail_pid=3000)
    row = _row(snapshot, 3000)
    assert row.open_count is None
    assert row.read_bps is None
    assert snapshot.detail_error == "permission denied reading this process's fd table"
    assert snapshot.detail_handles == ()


def test_kernel_threads_are_hidden_by_default(fake_proc) -> None:
    source = ProcfsSource(str(fake_proc.root), io_available=True, clock=Clock())
    snapshot = source.sample()
    assert 50 not in {row.pid for row in snapshot.processes}

    source_all = ProcfsSource(
        str(fake_proc.root),
        io_available=True,
        show_kernel_threads=True,
        clock=Clock(),
    )
    snapshot_all = source_all.sample()
    row = _row(snapshot_all, 50)
    assert row.name == "kworker/0:1"
    assert row.open_count == 0


def test_io_unavailable(fake_proc) -> None:
    source = ProcfsSource(str(fake_proc.root), io_available=False, clock=Clock())
    snapshot = source.sample(detail_pid=1000)
    assert snapshot.io_available is False
    assert all(row.read_bps is None for row in snapshot.processes)
    assert all(row.write_bps is None for row in snapshot.processes)
    assert snapshot.processes[0].open_count is not None


def test_missing_detail_pid(fake_proc) -> None:
    source = ProcfsSource(str(fake_proc.root), io_available=True, clock=Clock())
    snapshot = source.sample(detail_pid=999999)
    assert snapshot.detail_error == "process exited"


def test_pid_reuse_resets_the_rate_baseline(fake_proc) -> None:
    source = ProcfsSource(str(fake_proc.root), io_available=True, clock=Clock())
    source.sample(detail_pid=1000)

    stat = (fake_proc.root / "1000" / "stat").read_text()
    (fake_proc.root / "1000" / "stat").write_text(stat.replace("12345", "54321", 1))

    _rewrite_io(
        fake_proc.root,
        1000,
        rchar=90000,
        wchar=90000,
        read_bytes=90000,
        write_bytes=90000,
    )
    snapshot = source.sample(detail_pid=1000)
    row = _row(snapshot, 1000)
    assert row.read_bps is None
    assert row.write_bps is None
