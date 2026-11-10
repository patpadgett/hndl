"""Sampling backends: real procfs and a deterministic demo source."""

from __future__ import annotations

import math
import os
import platform
import sys
import time
from dataclasses import dataclass, replace
from typing import Protocol

from hndl import procfs
from hndl.filtering import matches_path
from hndl.models import Handle, IoCounters, ProcessRow, Snapshot


@dataclass(frozen=True, slots=True)
class Capabilities:
    io_available: bool
    can_detach: bool
    can_kill: bool
    demo: bool = False
    note: str = ""


class Source(Protocol):
    name: str
    capabilities: Capabilities

    def sample(
        self,
        *,
        detail_pid: int | None = None,
        filter_tokens: tuple[str, ...] = (),
        io_mode: str = "disk",
    ) -> Snapshot: ...


@dataclass(frozen=True, slots=True)
class _Prev:
    start_time: int
    at: float
    io: IoCounters


class ProcfsSource:
    """Read live process, descriptor, lock, and I/O data from procfs."""

    name = "procfs"

    def __init__(
        self,
        proc_root: str = "/proc",
        *,
        show_kernel_threads: bool = False,
        io_available: bool | None = None,
        clock=time.monotonic,
    ) -> None:
        self.root = proc_root
        self.show_kernel_threads = show_kernel_threads
        self._clock = clock
        self._prev: dict[int, _Prev] = {}
        self._users: dict[int, str] = {}
        if io_available is None:
            io_available = self._probe_io()
        self._io_available = io_available
        self._can_detach = sys.platform.startswith("linux") and platform.machine() == "x86_64"
        self.capabilities = Capabilities(
            io_available=self._io_available,
            can_detach=self._can_detach,
            can_kill=True,
            demo=False,
            note="" if self._io_available else "This kernel does not expose /proc/<pid>/io",
        )

    def _probe_io(self) -> bool:
        try:
            with open(os.path.join(self.root, str(os.getpid()), "io"), "r", encoding="ascii"):
                return True
        except OSError:
            return False

    def sample(
        self,
        *,
        detail_pid: int | None = None,
        filter_tokens: tuple[str, ...] = (),
        io_mode: str = "disk",
    ) -> Snapshot:
        started = time.perf_counter()
        sampled_at = time.time()
        now = self._clock()
        io_mode = io_mode if io_mode in {"disk", "syscall"} else "disk"

        locks = procfs.read_locks(self.root)
        lock_index = procfs.locks_by_pid(locks)

        rows: list[ProcessRow] = []
        detail_handles: tuple[Handle, ...] = ()
        detail_error: str | None = None
        detail_found = False
        seen: set[int] = set()

        for pid in procfs.iter_pids(self.root):
            stat = procfs.read_stat(self.root, pid)
            if stat is None:
                continue
            if not self.show_kernel_threads and (pid == 2 or stat.ppid == 2):
                continue

            seen.add(pid)
            name = procfs.read_comm(self.root, pid) or f"[{pid}]"
            uid = procfs.read_uid(self.root, pid)
            user = procfs.uid_to_name(uid, self._users) if uid is not None else "?"
            command = procfs.read_cmdline(self.root, pid)

            fds = procfs.list_fds(self.root, pid)
            handles: list[Handle] = []
            if fds is not None:
                for fd in fds:
                    target = procfs.read_fd_link(self.root, pid, fd)
                    if target is None:
                        continue
                    handles.append(
                        Handle(fd=fd, target=target, kind=procfs.kind_from_target(target))
                    )

            lock_modes = lock_index.get(pid, {})
            matches = (
                handles
                if not filter_tokens
                else [handle for handle in handles if matches_path(handle.target, filter_tokens)]
            )

            if filter_tokens and (fds is None or not matches):
                continue

            open_count: int | None
            if fds is None:
                open_count = None
            elif filter_tokens:
                open_count = len(matches)
            else:
                open_count = len(handles)

            locked_count = len(lock_modes)
            if filter_tokens and lock_modes:
                # Only lock-owning processes need the extra stat calls.
                matched_keys = set()
                for handle in matches:
                    st = procfs.stat_fd(self.root, pid, handle.fd)
                    if st is None:
                        continue
                    key = (os.major(st.st_dev), os.minor(st.st_dev), st.st_ino)
                    if key in lock_modes:
                        matched_keys.add(key)
                locked_count = len(matched_keys)

            read_bps, write_bps = self._rates(pid, stat.start_time, now, io_mode)

            rows.append(
                ProcessRow(
                    pid=pid,
                    name=name,
                    user=user,
                    command=command,
                    state=stat.state,
                    read_bps=read_bps,
                    write_bps=write_bps,
                    open_count=open_count,
                    locked_count=locked_count,
                    start_time=stat.start_time,
                )
            )

            if pid == detail_pid:
                detail_found = True
                if fds is None:
                    detail_error = "permission denied reading this process's fd table"
                else:
                    detail_handles = self._detail_handles(
                        pid, handles, lock_modes, filter_tokens
                    )

        self._prev = {pid: prev for pid, prev in self._prev.items() if pid in seen}

        total_locks = sum(row.locked_count for row in rows)

        if detail_pid is not None and not detail_found:
            if procfs.process_exists(self.root, detail_pid):
                detail_error = "not visible under the current filter"
            else:
                detail_error = "process exited"

        return Snapshot(
            processes=tuple(rows),
            detail_pid=detail_pid,
            detail_handles=detail_handles,
            detail_error=detail_error,
            filter_tokens=filter_tokens,
            io_mode=io_mode,
            io_available=self._io_available,
            sampled_at=sampled_at,
            duration_ms=(time.perf_counter() - started) * 1000.0,
            total_locks=total_locks,
        )

    def _rates(
        self, pid: int, start_time: int, now: float, io_mode: str
    ) -> tuple[float | None, float | None]:
        if not self._io_available:
            return None, None

        counters = procfs.read_io(self.root, pid)
        if counters is None:
            return None, None

        previous = self._prev.get(pid)
        read_bps: float | None = None
        write_bps: float | None = None
        if previous is not None and previous.start_time == start_time:
            elapsed = now - previous.at
            if elapsed > 0:
                if io_mode == "syscall":
                    read_now, read_then = counters.rchar, previous.io.rchar
                    write_now, write_then = counters.wchar, previous.io.wchar
                else:
                    read_now, read_then = counters.read_bytes, previous.io.read_bytes
                    write_now, write_then = counters.write_bytes, previous.io.write_bytes
                read_bps = max(0.0, (read_now - read_then) / elapsed)
                write_bps = max(0.0, (write_now - write_then) / elapsed)

        self._prev[pid] = _Prev(start_time=start_time, at=now, io=counters)
        return read_bps, write_bps

    def _detail_handles(
        self,
        pid: int,
        handles: list[Handle],
        lock_modes: dict,
        filter_tokens: tuple[str, ...],
    ) -> tuple[Handle, ...]:
        detailed: list[Handle] = []
        for handle in handles:
            if filter_tokens and not matches_path(handle.target, filter_tokens):
                continue

            info = procfs.read_fdinfo(self.root, pid, handle.fd)
            st = procfs.stat_fd(self.root, pid, handle.fd)

            kind = handle.kind
            perm = procfs.perm_from_flags(info.flags) if info is not None else ""
            size: int | None = None
            inode: int | None = None
            dev_major: int | None = None
            dev_minor: int | None = None
            lock = ""
            if st is not None:
                kind = (
                    handle.kind
                    if handle.kind in {"ANON", "MEMFD"}
                    else procfs.kind_from_mode(st.st_mode)
                )
                if kind in {"REG", "MEMFD"}:
                    size = st.st_size
                inode = st.st_ino
                dev_major = os.major(st.st_dev)
                dev_minor = os.minor(st.st_dev)
                lock = lock_modes.get((dev_major, dev_minor, inode), "")

            detailed.append(
                replace(
                    handle,
                    kind=kind,
                    perm=perm,
                    size=size,
                    lock=lock,
                    inode=inode,
                    dev_major=dev_major,
                    dev_minor=dev_minor,
                )
            )

        detailed.sort(key=lambda item: item.fd)
        return tuple(detailed)


# ---------------------------------------------------------------------------
# Demo source
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _DemoProcess:
    pid: int
    name: str
    user: str
    command: str
    read_bps: float
    write_bps: float
    state: str = "S"


_DEMO_PROCESSES = (
    _DemoProcess(
        12450,
        "postgres",
        "postgres",
        "postgres -D /var/lib/postgresql/18/main",
        1_180_000,
        452_000,
    ),
    _DemoProcess(
        8901,
        "node",
        "pat",
        "node /home/pat/projects/atlas/server.js --watch",
        12_800,
        3_400,
    ),
    _DemoProcess(
        15302,
        "sqlite3",
        "pat",
        "sqlite3 /srv/app/data/metrics.db",
        64_000,
        221_000,
    ),
    _DemoProcess(
        4421,
        "chrome",
        "pat",
        "/opt/google/chrome/chrome --type=renderer",
        3_100_000,
        780_000,
    ),
    _DemoProcess(
        5510,
        "code",
        "pat",
        "/usr/share/code/code --folder-uri file:///home/pat/projects/hndl",
        380_000,
        95_000,
    ),
    _DemoProcess(
        9021,
        "ffmpeg",
        "pat",
        "ffmpeg -i /media/source.mkv -c:v libx264 /media/export.mp4",
        182_000_000,
        174_000_000,
    ),
    _DemoProcess(
        1102,
        "dockerd",
        "root",
        "/usr/bin/dockerd -H fd:// --containerd=/run/containerd/containerd.sock",
        0,
        8_200,
    ),
    _DemoProcess(
        17500,
        "rsync",
        "pat",
        "rsync -a --delete /home/pat/ /mnt/nas/backup/pat/",
        41_000_000,
        39_500_000,
    ),
)


def _demo_handle(
    pid: int,
    fd: int,
    target: str,
    *,
    kind: str = "REG",
    perm: str = "r",
    size: int | None = None,
    lock: str = "",
) -> Handle:
    return Handle(
        fd=fd,
        target=target,
        kind=kind,
        perm=perm,
        size=size,
        lock=lock,
        inode=None if kind != "REG" else pid * 1000 + fd,
        dev_major=8 if kind == "REG" else None,
        dev_minor=1 if kind == "REG" else None,
    )


_DEMO_HANDLES: dict[int, tuple[Handle, ...]] = {
    12450: (
        _demo_handle(
            12450,
            3,
            "/var/lib/postgresql/18/main/base/16384/16399",
            perm="r+",
            size=8_388_608,
            lock="w",
        ),
        _demo_handle(
            12450,
            4,
            "/var/log/postgresql/postgresql-18-main.log",
            perm="a",
            size=42_991_616,
        ),
        _demo_handle(
            12450,
            5,
            "/var/lib/postgresql/18/main/pg_wal/000000010000000000000001",
            perm="r+",
            size=16_777_216,
            lock="w",
        ),
        _demo_handle(
            12450,
            6,
            "/var/lib/postgresql/18/main/base/16384/16385",
            perm="r",
            size=4_194_304,
        ),
        _demo_handle(
            12450,
            7,
            "/var/lib/postgresql/18/main/global/pg_control",
            perm="r+",
            size=8192,
            lock="r",
        ),
        _demo_handle(12450, 8, "socket:[4021881]", kind="SOCK", perm="r+"),
        _demo_handle(12450, 9, "pipe:[4021882]", kind="PIPE", perm="r+"),
        _demo_handle(12450, 10, "anon_inode:[eventpoll]", kind="ANON", perm="r"),
    ),
    8901: (
        _demo_handle(
            8901,
            18,
            "/home/pat/projects/atlas/node_modules/.vite/deps/react.js",
            perm="r",
            size=146_288,
        ),
        _demo_handle(
            8901,
            19,
            "/home/pat/projects/atlas/node_modules/.vite/deps/react-dom_client.js",
            perm="r",
            size=212_130,
        ),
        _demo_handle(8901, 20, "/home/pat/projects/atlas/app.log", perm="a", size=1_206_784),
        _demo_handle(8901, 21, "/home/pat/projects/atlas/server.js", perm="r", size=12_884),
        _demo_handle(8901, 22, "/home/pat/projects/atlas/.env", perm="r", size=481),
        _demo_handle(8901, 23, "socket:[4711002]", kind="SOCK", perm="r+"),
        _demo_handle(8901, 24, "socket:[4711003]", kind="SOCK", perm="r+"),
        _demo_handle(8901, 25, "pipe:[4711004]", kind="PIPE", perm="r"),
        _demo_handle(8901, 26, "anon_inode:[eventpoll]", kind="ANON", perm="r"),
        _demo_handle(8901, 27, "/dev/null", kind="CHR", perm="r+"),
    ),
    15302: (
        _demo_handle(
            15302,
            3,
            "/srv/app/data/metrics.db",
            perm="r+",
            size=671_088_640,
            lock="w",
        ),
        _demo_handle(
            15302,
            4,
            "/srv/app/data/metrics.db-wal",
            perm="r+",
            size=4_128_768,
            lock="w",
        ),
        _demo_handle(
            15302,
            5,
            "/srv/app/data/metrics.db-shm",
            perm="r+",
            size=32_768,
        ),
        _demo_handle(15302, 6, "/dev/urandom", kind="CHR", perm="r"),
    ),
    4421: (
        _demo_handle(
            4421,
            31,
            "/home/pat/.cache/google-chrome/Default/Cache/Cache_Data/index",
            perm="r+",
            size=5_242_880,
        ),
        _demo_handle(
            4421,
            32,
            "/home/pat/.config/google-chrome/Default/History",
            perm="r+",
            size=1_048_576,
            lock="w",
        ),
        _demo_handle(
            4421,
            33,
            "/home/pat/.cache/google-chrome/Default/Code Cache/js/index",
            perm="r+",
            size=78_643_200,
        ),
        _demo_handle(
            4421,
            34,
            "/proc/self/mem (deleted)",
            kind="REG",
            perm="r+",
            size=0,
        ),
        _demo_handle(4421, 35, "socket:[6120044]", kind="SOCK", perm="r+"),
        _demo_handle(4421, 36, "socket:[6120045]", kind="SOCK", perm="r+"),
        _demo_handle(4421, 37, "pipe:[6120046]", kind="PIPE", perm="r"),
    ),
    5510: (
        _demo_handle(
            5510,
            40,
            "/home/pat/.vscode-server/data/logs/20261023T101112/remoteagent.log",
            perm="a",
            size=8_912_896,
        ),
        _demo_handle(
            5510,
            41,
            "/home/pat/projects/hndl/src/hndl/app.py",
            perm="r",
            size=24_576,
        ),
        _demo_handle(
            5510,
            42,
            "/home/pat/projects/hndl/src/hndl/app.py.old (deleted)",
            perm="r",
            size=21_504,
        ),
        _demo_handle(
            5510,
            43,
            "/home/pat/.vscode-server/data/User/workspaceStorage/state.vscdb",
            perm="r+",
            size=196_608,
            lock="w",
        ),
        _demo_handle(5510, 44, "socket:[5099001]", kind="SOCK", perm="r+"),
        _demo_handle(5510, 45, "anon_inode:[eventfd]", kind="ANON", perm="r+"),
    ),
    9021: (
        _demo_handle(
            9021,
            3,
            "/media/source.mkv",
            perm="r",
            size=8_246_337_536,
            lock="r",
        ),
        _demo_handle(
            9021,
            4,
            "/media/export.mp4",
            perm="w",
            size=2_147_483_648,
        ),
        _demo_handle(9021, 5, "pipe:[7001001]", kind="PIPE", perm="r"),
        _demo_handle(9021, 6, "pipe:[7001002]", kind="PIPE", perm="w"),
    ),
    1102: (
        _demo_handle(
            1102,
            12,
            "/var/lib/docker/containers/2f7a/2f7a-json.log",
            perm="a",
            size=104_857_600,
        ),
        _demo_handle(
            1102,
            13,
            "/var/lib/docker/overlay2/8c1d/diff",
            kind="DIR",
            perm="r",
        ),
        _demo_handle(1102, 14, "socket:[1088001]", kind="SOCK", perm="r+"),
        _demo_handle(1102, 15, "anon_inode:[eventpoll]", kind="ANON", perm="r"),
    ),
    17500: (
        _demo_handle(
            17500,
            3,
            "/home/pat/backup.tar",
            perm="w",
            size=48_318_382_080,
        ),
        _demo_handle(
            17500,
            4,
            "/mnt/nas/backup/pat/backup.tar",
            perm="r",
            size=48_318_382_080,
        ),
        _demo_handle(17500, 5, "pipe:[8100001]", kind="PIPE", perm="r"),
    ),
}


class DemoSource:
    """Deterministic, fake data for screenshots, tests, and non-Linux hosts."""

    name = "demo"

    def __init__(self, clock=time.monotonic) -> None:
        self._clock = clock
        self.capabilities = Capabilities(
            io_available=True,
            can_detach=False,
            can_kill=False,
            demo=True,
            note="demo data; detach and kill are disabled",
        )

    def sample(
        self,
        *,
        detail_pid: int | None = None,
        filter_tokens: tuple[str, ...] = (),
        io_mode: str = "disk",
    ) -> Snapshot:
        started = time.perf_counter()
        now = self._clock()
        rows: list[ProcessRow] = []
        detail_handles: tuple[Handle, ...] = ()
        detail_error: str | None = None
        detail_found = False
        total_locks = 0

        for process in _DEMO_PROCESSES:
            handles = _DEMO_HANDLES.get(process.pid, ())
            matches = (
                handles
                if not filter_tokens
                else tuple(h for h in handles if matches_path(h.target, filter_tokens))
            )
            if filter_tokens and not matches:
                continue

            total_locks += sum(1 for handle in matches if handle.has_lock)
            wobble = 0.78 + 0.22 * math.sin(now * 1.7 + process.pid)
            read_bps = process.read_bps * wobble
            write_bps = process.write_bps * (1.4 - wobble / 2)
            rows.append(
                ProcessRow(
                    pid=process.pid,
                    name=process.name,
                    user=process.user,
                    command=process.command,
                    state=process.state,
                    read_bps=read_bps,
                    write_bps=write_bps,
                    open_count=len(matches),
                    locked_count=sum(1 for handle in matches if handle.has_lock),
                )
            )

            if process.pid == detail_pid:
                detail_found = True
                detail_handles = matches

        if detail_pid is not None and not detail_found:
            detail_error = "process exited"

        return Snapshot(
            processes=tuple(rows),
            detail_pid=detail_pid,
            detail_handles=detail_handles,
            detail_error=detail_error,
            filter_tokens=filter_tokens,
            io_mode=io_mode,
            io_available=True,
            sampled_at=time.time(),
            duration_ms=(time.perf_counter() - started) * 1000.0,
            total_locks=total_locks,
        )
