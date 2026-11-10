"""Integration tests for the experimental x86-64 descriptor detach.

These tests spawn real child processes and use ptrace, so they are skipped on
anything that is not Linux/x86-64.  The child is a direct descendant of the
test process, which keeps them working under ``kernel.yama.ptrace_scope=1``.
"""

from __future__ import annotations

import os
import platform
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import pytest

from hndl import inject, procfs
from hndl.models import Handle

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not sys.platform.startswith("linux") or platform.machine() != "x86_64",
        reason="descriptor detach is implemented for Linux x86-64 only",
    ),
]

CHILD = textwrap.dedent(
    """
    import fcntl, os, sys, threading, time

    target, beat_path, info_path, mode = sys.argv[1:5]
    handle = open(target, "w")
    fcntl.lockf(handle, fcntl.LOCK_EX)
    fd = handle.fileno()

    if mode == "threads":
        def beat():
            count = 0
            while True:
                count += 1
                with open(beat_path, "w", encoding="ascii") as out:
                    out.write(str(count))
                time.sleep(0.05)

        threading.Thread(target=beat, daemon=True).start()

    with open(info_path, "w", encoding="ascii") as out:
        out.write(f"{os.getpid()} {fd}")

    while True:
        time.sleep(0.5)
    """
)


def _wait_for(path: Path, timeout: float = 10.0) -> str:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            text = path.read_text(encoding="ascii").strip()
        except OSError:
            text = ""
        if text:
            return text
        time.sleep(0.01)
    raise AssertionError(f"child did not create {path} in time")


class Child:
    def __init__(self, tmp_path: Path, *, threads: bool = False) -> None:
        self.target = tmp_path / "locked.dat"
        self.target.write_text("payload", encoding="ascii")
        self.beat = tmp_path / "beat.txt"
        self.info = tmp_path / "info.txt"
        self.proc = subprocess.Popen(
            [
                sys.executable,
                "-c",
                CHILD,
                str(self.target),
                str(self.beat),
                str(self.info),
                "threads" if threads else "single",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        pid_text, fd_text = _wait_for(self.info).split()
        self.pid = int(pid_text)
        self.fd = int(fd_text)

    @property
    def stat(self) -> os.stat_result:
        return os.stat(self.target)

    @property
    def lock_key(self) -> tuple[int, int, int]:
        st = self.stat
        return (os.major(st.st_dev), os.minor(st.st_dev), st.st_ino)

    def lock_held(self) -> bool:
        index = procfs.locks_by_pid(procfs.read_locks())
        return self.lock_key in index.get(self.pid, {})

    def handle(self, **overrides) -> Handle:
        st = self.stat
        values = dict(
            fd=self.fd,
            target=str(self.target),
            kind="REG",
            perm="r+",
            inode=st.st_ino,
            dev_major=os.major(st.st_dev),
            dev_minor=os.minor(st.st_dev),
        )
        values.update(overrides)
        return Handle(**values)

    def close(self) -> None:
        if self.proc.poll() is None:
            self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=5)


@pytest.fixture
def single_child(tmp_path: Path):
    child = Child(tmp_path)
    try:
        yield child
    finally:
        child.close()


@pytest.fixture
def threaded_child(tmp_path: Path):
    child = Child(tmp_path, threads=True)
    try:
        yield child
    finally:
        child.close()


def _skip_if_ptrace_denied(error: Exception) -> None:
    text = str(error).lower()
    if "ptrace_scope" in text or "ptrace attach" in text:
        pytest.skip(str(error))


@pytest.mark.parametrize(
    ("pid", "needle"),
    [
        (1, "pid 1"),
        (os.getpid(), "itself"),
        (4_194_305, "no longer exists"),
    ],
    ids=["pid_1", "itself", "missing_process"],
)
def test_preflight_refuses_unsafe_or_missing_targets(pid: int, needle: str) -> None:
    check = inject.preflight(pid, 0)
    assert not check.ok
    assert needle in check.reason


def test_preflight_accepts_a_locked_descendant(single_child: Child) -> None:
    check = inject.preflight(single_child.pid, single_child.fd, single_child.handle())
    if not check.ok and "ptrace_scope" in check.reason:
        pytest.skip(check.reason)
    assert check.ok, check.reason
    assert check.warnings == ()


def test_preflight_rejects_a_changed_inode(single_child: Child) -> None:
    handle = single_child.handle(inode=single_child.stat.st_ino + 1)
    check = inject.preflight(single_child.pid, single_child.fd, handle)
    assert not check.ok
    assert "changed" in check.reason


def test_detach_closes_fd_and_releases_the_lock(single_child: Child) -> None:
    assert single_child.lock_held()
    pid, fd = single_child.pid, single_child.fd

    try:
        inject.detach_fd(pid, fd, single_child.handle())
    except inject.DetachPermission as exc:
        pytest.skip(str(exc))
    except inject.DetachError as exc:
        _skip_if_ptrace_denied(exc)
        raise

    assert not os.path.exists(f"/proc/{pid}/fd/{fd}")
    assert not single_child.lock_held()
    assert single_child.proc.poll() is None, "the target process must survive"


def test_detach_refuses_a_stale_inode_without_closing(single_child: Child) -> None:
    handle = single_child.handle(inode=single_child.stat.st_ino + 1)
    with pytest.raises(inject.DetachError):
        inject.detach_fd(single_child.pid, single_child.fd, handle)

    assert os.path.exists(f"/proc/{single_child.pid}/fd/{single_child.fd}")
    assert single_child.lock_held()
    assert single_child.proc.poll() is None


def test_detach_keeps_all_threads_running(threaded_child: Child) -> None:
    pid, fd = threaded_child.pid, threaded_child.fd
    before = len(os.listdir(f"/proc/{pid}/task"))
    assert before >= 2

    try:
        inject.detach_fd(pid, fd, threaded_child.handle())
    except inject.DetachPermission as exc:
        pytest.skip(str(exc))
    except inject.DetachError as exc:
        _skip_if_ptrace_denied(exc)
        raise

    assert not os.path.exists(f"/proc/{pid}/fd/{fd}")
    assert not threaded_child.lock_held()
    assert threaded_child.proc.poll() is None

    # The heartbeat thread writes from the target; verify it is still scheduled.
    first = int(_wait_for(threaded_child.beat))
    time.sleep(0.25)
    second = int(threaded_child.beat.read_text(encoding="ascii").strip())
    assert second > first, "heartbeat thread stopped after the detach"
    assert len(os.listdir(f"/proc/{pid}/task")) >= before


def test_terminate_process_refuses_pid_1() -> None:
    with pytest.raises(inject.DetachError):
        inject.terminate_process(1)


def test_terminate_process_refuses_kernel_threads() -> None:
    if procfs.read_stat("/proc", 2) is None:
        pytest.skip("pid 2 is not present on this host")
    with pytest.raises(inject.DetachError):
        inject.terminate_process(2)


def test_terminate_process_stops_a_child(single_child: Child) -> None:
    inject.terminate_process(single_child.pid)
    single_child.proc.wait(timeout=5)
    assert single_child.proc.poll() is not None
