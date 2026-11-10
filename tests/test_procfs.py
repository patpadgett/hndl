from __future__ import annotations

import os
from pathlib import Path

from hndl import procfs
from hndl.models import Lock


def test_perm_from_flags() -> None:
    assert procfs.perm_from_flags(0) == "r"
    assert procfs.perm_from_flags(os.O_WRONLY) == "w"
    assert procfs.perm_from_flags(os.O_RDWR) == "r+"
    assert procfs.perm_from_flags(os.O_WRONLY | os.O_APPEND) == "a"
    assert procfs.perm_from_flags(os.O_RDWR | os.O_APPEND) == "a+"
    assert procfs.perm_from_flags(getattr(os, "O_PATH", 0o10000000)) == "path"


def test_kind_from_target() -> None:
    assert procfs.kind_from_target("/var/log/app.log") == "REG"
    assert procfs.kind_from_target("socket:[123]") == "SOCK"
    assert procfs.kind_from_target("pipe:[123]") == "PIPE"
    assert procfs.kind_from_target("anon_inode:[eventpoll]") == "ANON"
    assert procfs.kind_from_target("/memfd:name (deleted)") == "MEMFD"


def test_read_locks_skips_waiting_and_ofd_locks(tmp_path: Path) -> None:
    locks = tmp_path / "locks"
    locks.write_text(
        "1: POSIX  ADVISORY  WRITE 1234 08:01:123456 0 EOF\n"
        "2: -> POSIX  ADVISORY  WRITE 1234 08:01:123457 0 EOF\n"
        "3: FLOCK  ADVISORY  READ 1234 00:3f:659 0 EOF\n"
        "4: OFDLCK ADVISORY  READ -1 08:01:123459 0 EOF\n"
        "5: POSIX  ADVISORY  READ 5678 08:01:123460 128 128\n",
        encoding="ascii",
    )
    parsed = procfs.read_locks(str(tmp_path))
    assert len(parsed) == 3
    assert parsed[0] == Lock(key=(8, 1, 123456), kind="POSIX", mode="w", pid=1234, start=0, end=None)
    assert parsed[1].kind == "FLOCK"
    assert parsed[1].key == (0, 0x3F, 659)
    assert parsed[2].start == 128 and parsed[2].end == 128


def test_locks_by_pid_merges_ranges() -> None:
    locks = (
        Lock(key=(8, 1, 1), kind="POSIX", mode="r", pid=10),
        Lock(key=(8, 1, 1), kind="POSIX", mode="w", pid=10),
        Lock(key=(8, 1, 2), kind="FLOCK", mode="w", pid=10),
        Lock(key=(8, 1, 3), kind="POSIX", mode="r", pid=11),
    )
    index = procfs.locks_by_pid(locks)
    assert index[10][(8, 1, 1)] == "rw"
    assert index[10][(8, 1, 2)] == "w"
    assert index[11][(8, 1, 3)] == "r"


def test_read_io_and_fdinfo(tmp_path: Path) -> None:
    # read_io expects <root>/<pid>/io; write the same shape for a tiny fake pid.
    (tmp_path / "42").mkdir()
    (tmp_path / "42" / "io").write_text(
        "rchar: 11\n"
        "wchar: 22\n"
        "syscr: 3\n"
        "syscw: 4\n"
        "read_bytes: 55\n"
        "write_bytes: 66\n"
        "cancelled_write_bytes: 7\n",
        encoding="ascii",
    )
    counters = procfs.read_io(str(tmp_path), 42)
    assert counters is not None
    assert counters.rchar == 11
    assert counters.read_bytes == 55
    assert counters.cancelled_write_bytes == 7

    (tmp_path / "42" / "fdinfo").mkdir()
    (tmp_path / "42" / "fdinfo" / "3").write_text(
        "pos:\t12\nflags:\t0100002\nino:\t99\n",
        encoding="ascii",
    )
    info = procfs.read_fdinfo(str(tmp_path), 42, 3)
    assert info is not None
    assert info.flags == 0o100002
    assert info.pos == 12
    assert info.ino == 99
    assert procfs.perm_from_flags(info.flags) == "r+"


def test_parse_fdinfo_flags() -> None:
    assert procfs.parse_fdinfo_flags("02100002") == 0o2100002
    assert procfs.parse_fdinfo_flags("nope") is None
