"""Immutable data structures shared by the scanner, TUI, and CLI."""

from __future__ import annotations

from dataclasses import dataclass, field

# (major, minor, inode) as reported by stat(2) and /proc/locks.
LockKey = tuple[int, int, int]


@dataclass(frozen=True, slots=True)
class IoCounters:
    """A snapshot of /proc/<pid>/io."""

    rchar: int = 0
    wchar: int = 0
    syscr: int = 0
    syscw: int = 0
    read_bytes: int = 0
    write_bytes: int = 0
    cancelled_write_bytes: int = 0


@dataclass(frozen=True, slots=True)
class Lock:
    """One held lock from /proc/locks."""

    key: LockKey
    kind: str
    mode: str
    pid: int | None
    start: int | None = None
    end: int | None = None


@dataclass(frozen=True, slots=True)
class Handle:
    """One file descriptor belonging to a process."""

    fd: int
    target: str
    kind: str = "REG"
    perm: str = ""
    size: int | None = None
    lock: str = ""
    inode: int | None = None
    dev_major: int | None = None
    dev_minor: int | None = None

    @property
    def path(self) -> str:
        """The target path with control characters made visible."""
        from hndl.format import clean_text

        return clean_text(self.target)

    @property
    def deleted(self) -> bool:
        return self.target.endswith(" (deleted)")

    @property
    def is_regular(self) -> bool:
        return self.kind == "REG"

    @property
    def dev(self) -> tuple[int, int] | None:
        if self.dev_major is None or self.dev_minor is None:
            return None
        return (self.dev_major, self.dev_minor)

    @property
    def has_lock(self) -> bool:
        return bool(self.lock)

    @property
    def lock_label(self) -> str:
        if not self.lock:
            return ""
        return self.lock.upper()

    @property
    def lock_key(self) -> LockKey | None:
        if self.inode is None or self.dev_major is None or self.dev_minor is None:
            return None
        return (self.dev_major, self.dev_minor, self.inode)


@dataclass(frozen=True, slots=True)
class ProcessRow:
    pid: int
    name: str
    user: str
    command: str
    state: str
    read_bps: float | None
    write_bps: float | None
    open_count: int | None
    locked_count: int
    start_time: int = 0

    @property
    def io_known(self) -> bool:
        return self.read_bps is not None and self.write_bps is not None

    @property
    def total_bps(self) -> float | None:
        if self.read_bps is None and self.write_bps is None:
            return None
        return (self.read_bps or 0.0) + (self.write_bps or 0.0)


@dataclass(frozen=True, slots=True)
class Snapshot:
    """The result of one sampling pass."""

    processes: tuple[ProcessRow, ...] = field(default_factory=tuple)
    detail_pid: int | None = None
    detail_handles: tuple[Handle, ...] = field(default_factory=tuple)
    detail_error: str | None = None
    filter_tokens: tuple[str, ...] = field(default_factory=tuple)
    io_mode: str = "disk"
    io_available: bool = True
    sampled_at: float = 0.0
    duration_ms: float = 0.0
    total_locks: int = 0

    @property
    def open_count(self) -> int:
        return sum(row.open_count or 0 for row in self.processes)

    @property
    def total_read_bps(self) -> float | None:
        values = [row.read_bps for row in self.processes if row.read_bps is not None]
        return sum(values) if values else None

    @property
    def total_write_bps(self) -> float | None:
        values = [row.write_bps for row in self.processes if row.write_bps is not None]
        return sum(values) if values else None


@dataclass(frozen=True, slots=True)
class Preflight:
    """Safety checks for an experimental descriptor detach."""

    ok: bool
    reason: str = ""
    warnings: tuple[str, ...] = field(default_factory=tuple)
