"""Low-level readers for Linux procfs.

Everything here is deliberately dependency-free and tolerant of processes
disappearing mid-scan.  The TUI may call this once per second, so the hot
paths avoid ``pathlib`` and repeated stat calls where practical.
"""

from __future__ import annotations

import os
import pwd
import stat as stat_module
from dataclasses import dataclass

from hndl.models import IoCounters, Lock, LockKey


@dataclass(frozen=True, slots=True)
class ProcStat:
    state: str
    ppid: int
    start_time: int


@dataclass(frozen=True, slots=True)
class FdInfo:
    flags: int
    pos: int = 0
    ino: int | None = None


def _path(root: str, *parts: str | int) -> str:
    return os.path.join(root, *(str(part) for part in parts))


def iter_pids(root: str = "/proc") -> list[int]:
    """Return numeric procfs entries, newest kernel threads included."""
    try:
        names = os.listdir(root)
    except OSError:
        return []
    return sorted(int(name) for name in names if name.isdigit())


def process_exists(root: str, pid: int) -> bool:
    return os.path.isdir(_path(root, pid))


def read_comm(root: str, pid: int) -> str:
    try:
        with open(_path(root, pid, "comm"), "r", encoding="utf-8", errors="replace") as handle:
            return handle.read().strip()
    except OSError:
        return ""


def read_stat(root: str, pid: int) -> ProcStat | None:
    """Parse the fields of /proc/<pid>/stat we care about.

    Field 2 (comm) can contain spaces and parentheses, so we split around the
    final ``)`` rather than tokenising the whole line.
    """
    try:
        with open(_path(root, pid, "stat"), "r", encoding="utf-8", errors="replace") as handle:
            text = handle.read()
    except OSError:
        return None

    close_paren = text.rfind(")")
    if close_paren < 0:
        return None

    fields = text[close_paren + 2 :].split()
    if len(fields) < 20:
        return None
    try:
        ppid = int(fields[1])
        start_time = int(fields[19])
    except (ValueError, IndexError):
        return None
    return ProcStat(state=fields[0], ppid=ppid, start_time=start_time)


def read_cmdline(root: str, pid: int) -> str:
    try:
        with open(_path(root, pid, "cmdline"), "rb") as handle:
            raw = handle.read()
    except OSError:
        return ""
    if not raw:
        return ""
    parts = [part.decode("utf-8", "replace") for part in raw.split(b"\0") if part]
    return " ".join(parts).strip()


def read_uid(root: str, pid: int) -> int | None:
    """The owner of /proc/<pid> is the process's real uid."""
    try:
        return os.stat(_path(root, pid)).st_uid
    except OSError:
        return None


def read_io(root: str, pid: int) -> IoCounters | None:
    """Read /proc/<pid>/io, or None when the kernel doesn't provide it."""
    try:
        with open(_path(root, pid, "io"), "r", encoding="ascii", errors="replace") as handle:
            lines = handle.read().splitlines()
    except OSError:
        return None

    values: dict[str, int] = {}
    for line in lines:
        key, _, value = line.partition(":")
        if not key:
            continue
        try:
            values[key] = int(value.strip())
        except ValueError:
            continue

    if not values:
        return None
    return IoCounters(
        rchar=values.get("rchar", 0),
        wchar=values.get("wchar", 0),
        syscr=values.get("syscr", 0),
        syscw=values.get("syscw", 0),
        read_bytes=values.get("read_bytes", 0),
        write_bytes=values.get("write_bytes", 0),
        cancelled_write_bytes=values.get("cancelled_write_bytes", 0),
    )


def list_fds(root: str, pid: int) -> list[int] | None:
    """List fd numbers, or None if the fd table isn't readable."""
    try:
        names = os.listdir(_path(root, pid, "fd"))
    except OSError:
        return None
    fds: list[int] = []
    for name in names:
        try:
            fds.append(int(name))
        except ValueError:
            continue
    fds.sort()
    return fds


def read_fd_link(root: str, pid: int, fd: int) -> str | None:
    try:
        return os.readlink(_path(root, pid, "fd", fd))
    except OSError:
        return None


def read_fdinfo(root: str, pid: int, fd: int) -> FdInfo | None:
    try:
        with open(_path(root, pid, "fdinfo", fd), "r", encoding="ascii", errors="replace") as handle:
            text = handle.read()
    except OSError:
        return None

    flags: int | None = None
    pos = 0
    ino: int | None = None
    for line in text.splitlines():
        key, _, value = line.partition(":")
        value = value.strip()
        try:
            if key == "flags":
                flags = int(value, 8)
            elif key == "pos":
                pos = int(value)
            elif key == "ino":
                ino = int(value)
        except ValueError:
            continue
    if flags is None:
        return None
    return FdInfo(flags=flags, pos=pos, ino=ino)


def stat_fd(root: str, pid: int, fd: int) -> os.stat_result | None:
    try:
        return os.stat(_path(root, pid, "fd", fd))
    except OSError:
        return None


def parse_fdinfo_flags(flags_text: str) -> int | None:
    """Parse the octal ``flags:`` line from /proc/<pid>/fdinfo/<fd>."""
    try:
        return int(flags_text.strip(), 8)
    except ValueError:
        return None


def perm_from_flags(flags: int) -> str:
    """Convert open(2) flags into an r/w/a/r+/a+ summary."""
    o_path = getattr(os, "O_PATH", 0)
    if o_path and flags & o_path:
        return "path"

    access = flags & 0o3
    append = bool(flags & os.O_APPEND)
    if access == 0:
        return "a" if append else "r"
    if access == 1:
        return "a" if append else "w"
    return "a+" if append else "r+"


def kind_from_target(target: str) -> str:
    if target.startswith("socket:"):
        return "SOCK"
    if target.startswith("pipe:"):
        return "PIPE"
    if target.startswith("anon_inode:"):
        return "ANON"
    if target.startswith("/memfd:"):
        return "MEMFD"
    if target.startswith("/"):
        return "REG"
    return "UNKNOWN"


def kind_from_mode(mode: int) -> str:
    if stat_module.S_ISREG(mode):
        return "REG"
    if stat_module.S_ISDIR(mode):
        return "DIR"
    if stat_module.S_ISCHR(mode):
        return "CHR"
    if stat_module.S_ISBLK(mode):
        return "BLK"
    if stat_module.S_ISFIFO(mode):
        return "FIFO"
    if stat_module.S_ISSOCK(mode):
        return "SOCK"
    if stat_module.S_ISLNK(mode):
        return "LNK"
    return "UNKNOWN"


def read_locks(root: str = "/proc") -> tuple[Lock, ...]:
    """Parse held entries from /proc/locks.

    Waiting locks (marked with ``->``) and open-file-description locks whose
    owner is reported as -1 are skipped: hndl attributes locks to a pid.
    """
    try:
        with open(_path(root, "locks"), "r", encoding="ascii", errors="replace") as handle:
            lines = handle.read().splitlines()
    except OSError:
        return ()

    locks: list[Lock] = []
    for line in lines:
        parts = line.split()
        if len(parts) < 8:
            continue
        if parts[1] == "->":
            continue

        kind = parts[1]
        if parts[3].startswith("READ"):
            mode = "r"
        elif parts[3].startswith("WRITE"):
            mode = "w"
        else:
            continue

        try:
            pid = int(parts[4])
        except ValueError:
            continue
        if pid <= 0:
            continue

        device = parts[5].split(":")
        if len(device) != 3:
            continue
        try:
            major = int(device[0], 16)
            minor = int(device[1], 16)
            inode = int(device[2], 10)
        except ValueError:
            continue

        start = None if parts[6] == "EOF" else _maybe_int(parts[6])
        end = None if parts[7] == "EOF" else _maybe_int(parts[7])
        locks.append(
            Lock(
                key=(major, minor, inode),
                kind=kind,
                mode=mode,
                pid=pid,
                start=start,
                end=end,
            )
        )
    return tuple(locks)


def _maybe_int(text: str) -> int | None:
    try:
        return int(text)
    except ValueError:
        return None


def merge_lock_modes(left: str, right: str) -> str:
    if not left:
        return right
    if not right or left == right:
        return left
    return "rw"


def locks_by_pid(locks: tuple[Lock, ...]) -> dict[int, dict[LockKey, str]]:
    """Collapse lock ranges into ``pid -> {(dev, inode): mode}``."""
    result: dict[int, dict[LockKey, str]] = {}
    for lock in locks:
        if lock.pid is None:
            continue
        modes = result.setdefault(lock.pid, {})
        modes[lock.key] = merge_lock_modes(modes.get(lock.key, ""), lock.mode)
    return result


def uid_to_name(uid: int, cache: dict[int, str] | None = None) -> str:
    if cache is not None and uid in cache:
        return cache[uid]
    try:
        name = pwd.getpwuid(uid).pw_name
    except KeyError:
        name = str(uid)
    if cache is not None:
        cache[uid] = name
    return name


def read_status_field(root: str, pid: int, field: str) -> str | None:
    """Read one ``Key: value`` line from /proc/<pid>/status."""
    try:
        with open(_path(root, pid, "status"), "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                key, _, value = line.partition(":")
                if key == field:
                    return value.strip()
    except OSError:
        return None
    return None
