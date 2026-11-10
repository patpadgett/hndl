"""Experimental, explicitly-confirmed file descriptor detach.

Closing a descriptor inside another process requires executing ``close(fd)``
in that process.  There is no kernel API that does this directly, so hndl
freezes the target's threads, borrows a few bytes at the current instruction
pointer, executes a raw ``syscall`` instruction (x86-64 ``close``), and
restores everything before detaching.

This is powerful and inherently risky: the target may not expect a descriptor
to disappear.  The UI requires a confirmation checkbox and never hides this
behind a single keystroke.  Refusals are preferred over guesses.
"""

from __future__ import annotations

import ctypes
import errno
import os
import platform
import signal
import sys
import time
from dataclasses import dataclass

from hndl import procfs
from hndl.models import Handle, Preflight

# ptrace(2) request numbers (x86-64, but the generic values are stable).
PTRACE_PEEKTEXT = 1
PTRACE_POKETEXT = 4
PTRACE_SINGLESTEP = 9
PTRACE_GETREGS = 12
PTRACE_SETREGS = 13
PTRACE_DETACH = 17
PTRACE_SEIZE = 0x4206
PTRACE_INTERRUPT = 0x4207

__WALL = 0x40000000
SYS_CLOSE = 3
SYSCALL_OPCODE = 0x050F  # bytes 0f 05, little-endian word


class DetachError(RuntimeError):
    """Base class for a refused or failed detach."""


class DetachUnsupported(DetachError):
    pass


class DetachPermission(DetachError):
    pass


class DetachConflict(DetachError):
    pass


class UserRegsX86_64(ctypes.Structure):
    _fields_ = [
        ("r15", ctypes.c_ulonglong),
        ("r14", ctypes.c_ulonglong),
        ("r13", ctypes.c_ulonglong),
        ("r12", ctypes.c_ulonglong),
        ("rbp", ctypes.c_ulonglong),
        ("rbx", ctypes.c_ulonglong),
        ("r11", ctypes.c_ulonglong),
        ("r10", ctypes.c_ulonglong),
        ("r9", ctypes.c_ulonglong),
        ("r8", ctypes.c_ulonglong),
        ("rax", ctypes.c_ulonglong),
        ("rcx", ctypes.c_ulonglong),
        ("rdx", ctypes.c_ulonglong),
        ("rsi", ctypes.c_ulonglong),
        ("rdi", ctypes.c_ulonglong),
        ("orig_rax", ctypes.c_ulonglong),
        ("rip", ctypes.c_ulonglong),
        ("cs", ctypes.c_ulonglong),
        ("eflags", ctypes.c_ulonglong),
        ("rsp", ctypes.c_ulonglong),
        ("ss", ctypes.c_ulonglong),
        ("fs_base", ctypes.c_ulonglong),
        ("gs_base", ctypes.c_ulonglong),
        ("ds", ctypes.c_ulonglong),
        ("es", ctypes.c_ulonglong),
        ("fs", ctypes.c_ulonglong),
        ("gs", ctypes.c_ulonglong),
    ]


_libc = ctypes.CDLL(None, use_errno=True)
_ptrace = _libc.ptrace
_ptrace.restype = ctypes.c_long
_ptrace.argtypes = [
    ctypes.c_uint,
    ctypes.c_int,
    ctypes.c_void_p,
    ctypes.c_void_p,
]


def _call(request: int, tid: int, addr: int | None = None, data=None) -> int:
    """Call ptrace, raising OSError with the kernel's errno on failure."""
    ctypes.set_errno(0)
    addr_ptr = ctypes.c_void_p(addr) if addr is not None else None
    result = _ptrace(request, tid, addr_ptr, data)
    err = ctypes.get_errno()
    if result == -1 and err:
        raise OSError(err, os.strerror(err))
    return result


def _peek_word(tid: int, addr: int) -> int:
    ctypes.set_errno(0)
    result = _ptrace(PTRACE_PEEKTEXT, tid, ctypes.c_void_p(addr), None)
    err = ctypes.get_errno()
    if result == -1 and err:
        raise OSError(err, os.strerror(err))
    return ctypes.c_ulong(result).value


def _poke_word(tid: int, addr: int, word: int) -> None:
    _call(PTRACE_POKETEXT, tid, addr, ctypes.c_void_p(word))


def _get_regs(tid: int) -> UserRegsX86_64:
    regs = UserRegsX86_64()
    _call(PTRACE_GETREGS, tid, None, ctypes.byref(regs))
    return regs


def _set_regs(tid: int, regs: UserRegsX86_64) -> None:
    _call(PTRACE_SETREGS, tid, None, ctypes.byref(regs))


def _thread_ids(pid: int) -> list[int]:
    try:
        names = os.listdir(f"/proc/{pid}/task")
    except OSError as exc:
        raise DetachConflict(f"cannot list threads for pid {pid}: {exc.strerror}") from exc
    return sorted(int(name) for name in names if name.isdigit())


def _wait_stop(tid: int, timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while True:
        try:
            waited, status = os.waitpid(tid, os.WNOHANG | os.WUNTRACED | __WALL)
        except ChildProcessError as exc:
            raise DetachConflict(f"thread {tid} is no longer traceable") from exc
        if waited == tid:
            if os.WIFSTOPPED(status):
                return True
            raise DetachConflict(f"thread {tid} exited while it was being stopped")
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.002)


@dataclass
class _StoppedThreads:
    pid: int
    timeout: float = 2.0

    def __post_init__(self) -> None:
        self.seized: list[int] = []
        self.stopped: set[int] = set()

    def attach(self) -> None:
        if not sys.platform.startswith("linux"):
            raise DetachUnsupported("descriptor detach is Linux-only")

        # A process can create threads while we attach. Three passes is plenty;
        # anything more is a sign that we should back out.
        for _ in range(3):
            try:
                tids = _thread_ids(self.pid)
            except DetachConflict:
                raise

            new_tids = [tid for tid in tids if tid not in self.seized]
            for tid in new_tids:
                tracer = procfs.read_status_field(f"/proc/{self.pid}/task", tid, "TracerPid")
                if tracer not in (None, "0"):
                    raise DetachConflict(
                        f"thread {tid} is already being traced (TracerPid={tracer})"
                    )
                try:
                    _call(PTRACE_SEIZE, tid)
                except OSError as exc:
                    if exc.errno == errno.ESRCH:
                        continue
                    if exc.errno == errno.EPERM:
                        raise DetachPermission(
                            "ptrace attach was denied. On kernels with "
                            "kernel.yama.ptrace_scope=1, only descendants of hndl can be "
                            "traced; run hndl as root or set the scope to 0."
                        ) from exc
                    raise DetachError(f"PTRACE_SEIZE({tid}) failed: {exc.strerror}") from exc
                self.seized.append(tid)

            for tid in new_tids:
                if tid not in self.seized or tid in self.stopped:
                    continue
                try:
                    _call(PTRACE_INTERRUPT, tid)
                except OSError as exc:
                    if exc.errno == errno.ESRCH:
                        continue
                    raise DetachError(
                        f"PTRACE_INTERRUPT({tid}) failed: {exc.strerror}"
                    ) from exc
                if not _wait_stop(tid, self.timeout):
                    raise DetachConflict(
                        f"timed out waiting for thread {tid} to stop "
                        "(it may be stuck in uninterruptible I/O)"
                    )
                self.stopped.add(tid)

            try:
                current = set(_thread_ids(self.pid))
            except DetachConflict:
                raise
            if current.issubset(self.stopped):
                return

        raise DetachConflict("target kept creating threads while hndl was attaching")

    def detach(self) -> None:
        failures: list[str] = []
        for tid in reversed(self.seized):
            if tid not in self.stopped:
                # A seize can succeed just before an interrupt fails. PTRACE_DETACH
                # needs the thread stopped, so try once more before giving up.
                try:
                    _call(PTRACE_INTERRUPT, tid)
                    if not _wait_stop(tid, min(self.timeout, 0.5)):
                        failures.append(f"{tid}: still running")
                        continue
                    self.stopped.add(tid)
                except OSError as exc:
                    if exc.errno == errno.ESRCH:
                        continue
                    failures.append(f"{tid}: {exc.strerror}")
                    continue
            try:
                _call(PTRACE_DETACH, tid)
            except OSError as exc:
                if exc.errno != errno.ESRCH:
                    failures.append(f"{tid}: {exc.strerror}")
            self.stopped.discard(tid)
        if failures:
            raise DetachError(
                "some threads could not be detached (they may still be stopped): "
                + "; ".join(failures)
            )


def _is_64bit(pid: int) -> bool | None:
    """Return False for a 32-bit ELF executable, None when unknown."""
    try:
        with open(f"/proc/{pid}/exe", "rb") as handle:
            header = handle.read(5)
    except OSError:
        return None
    if len(header) < 5 or header[:4] != b"\x7fELF":
        return None
    return header[4] == 2


def _is_descendant(pid: int, ancestor: int | None = None) -> bool:
    ancestor = os.getpid() if ancestor is None else ancestor
    current = pid
    for _ in range(128):
        if current == ancestor:
            return True
        if current <= 1:
            return False
        stat = procfs.read_stat("/proc", current)
        if stat is None:
            return False
        current = stat.ppid
    return False


def _yama_scope() -> int | None:
    try:
        with open("/proc/sys/kernel/yama/ptrace_scope", "r", encoding="ascii") as handle:
            return int(handle.read().strip())
    except (OSError, ValueError):
        return None


def preflight(pid: int, fd: int, handle: Handle | None = None) -> Preflight:
    """Cheap checks that avoid attaching just to discover an obvious refusal."""
    if not sys.platform.startswith("linux"):
        return Preflight(False, "descriptor detach is only implemented on Linux")
    if platform.machine() != "x86_64":
        return Preflight(
            False,
            f"descriptor detach is not implemented for {platform.machine() or 'this CPU'} "
            "(x86_64 only for now)",
        )
    if pid <= 1:
        return Preflight(False, "refusing to touch pid 1 or the idle task")
    if pid == os.getpid():
        return Preflight(False, "refusing to detach a descriptor from hndl itself")
    if fd < 0:
        return Preflight(False, "invalid file descriptor")

    stat = procfs.read_stat("/proc", pid)
    if stat is None:
        return Preflight(False, "process no longer exists")
    if stat.state in {"Z", "X", "x"}:
        return Preflight(False, "process is a zombie or dead")

    tracer = procfs.read_status_field("/proc", pid, "TracerPid")
    if tracer not in (None, "0"):
        return Preflight(False, f"process is already being traced (TracerPid={tracer})")

    try:
        owner = os.stat(f"/proc/{pid}").st_uid
    except OSError as exc:
        return Preflight(False, f"cannot inspect process: {exc.strerror}")
    if owner != os.geteuid() and os.geteuid() != 0:
        return Preflight(
            False,
            f"process is owned by uid {owner}; hndl runs as uid {os.geteuid()}",
        )

    try:
        st = os.stat(f"/proc/{pid}/fd/{fd}")
    except OSError as exc:
        return Preflight(False, f"descriptor is not open: {exc.strerror}")
    if handle is not None:
        if handle.inode is not None and handle.inode != st.st_ino:
            return Preflight(False, "descriptor changed since the snapshot was taken")
        if handle.dev is not None and handle.dev != (
            os.major(st.st_dev),
            os.minor(st.st_dev),
        ):
            return Preflight(False, "descriptor points at a different device now")

    warnings: list[str] = []
    scope = _yama_scope()
    if scope == 3:
        return Preflight(
            False,
            "kernel.yama.ptrace_scope is 3 (ptrace attach is disabled entirely)",
        )
    if scope == 2 and os.geteuid() != 0:
        return Preflight(
            False,
            "kernel.yama.ptrace_scope is 2 (admin-only); run hndl as root "
            "or lower the scope",
        )
    if scope == 1 and os.geteuid() != 0 and not _is_descendant(pid):
        warnings.append(
            "kernel.yama.ptrace_scope=1: attaching to a non-descendant will be denied. "
            "Launch the target under hndl, run hndl as root, or lower the scope."
        )
    if fd < 3:
        warnings.append(
            "this is a standard I/O descriptor; closing it can break the "
            "target's logging or interactive I/O"
        )

    is_64 = _is_64bit(pid)
    if is_64 is False:
        return Preflight(False, "32-bit processes are not supported by the injector")
    if is_64 is None:
        warnings.append("could not read the target ELF header; assuming a 64-bit process")

    return Preflight(True, "", tuple(warnings))


def detach_fd(
    pid: int,
    fd: int,
    handle: Handle | None = None,
    *,
    timeout: float = 2.0,
) -> None:
    """Close ``fd`` inside ``pid`` via ptrace and restore the target.

    Raises :class:`DetachError` (or a subclass) on any refusal or failure.
    """
    check = preflight(pid, fd, handle)
    if not check.ok:
        raise DetachError(check.reason)

    before = procfs.read_stat("/proc", pid)
    if before is None:
        raise DetachConflict("process exited before attach")
    expected_start = before.start_time

    threads = _StoppedThreads(pid, timeout=timeout)
    primary_error: BaseException | None = None
    try:
        threads.attach()

        after = procfs.read_stat("/proc", pid)
        if after is None or after.start_time != expected_start:
            raise DetachConflict("pid was reused while hndl was attaching")

        try:
            st = os.stat(f"/proc/{pid}/fd/{fd}")
        except OSError as exc:
            raise DetachConflict(f"descriptor vanished before detach: {exc.strerror}") from exc
        if handle is not None:
            if handle.inode is not None and handle.inode != st.st_ino:
                raise DetachConflict("descriptor changed since the snapshot was taken")
            if handle.dev is not None and handle.dev != (
                os.major(st.st_dev),
                os.minor(st.st_dev),
            ):
                raise DetachConflict("descriptor now points at a different device")

        _inject_close(pid, fd, timeout=timeout)

        try:
            os.stat(f"/proc/{pid}/fd/{fd}")
        except FileNotFoundError:
            return
        except OSError:
            return
        raise DetachError(
            "close() returned, but the descriptor is still present "
            "(the target may have duplicated it)"
        )
    except BaseException as exc:
        primary_error = exc
        raise
    finally:
        try:
            threads.detach()
        except DetachError:
            if primary_error is None:
                raise


def _inject_close(pid: int, fd: int, *, timeout: float) -> None:
    """Execute one close(fd) syscall in the stopped thread group leader."""
    regs = _get_regs(pid)
    saved = UserRegsX86_64.from_buffer_copy(regs)

    if regs.rip == 0:
        raise DetachUnsupported("target has a null instruction pointer")

    # Align down so the 2-byte syscall fits inside one ptrace word. The caller
    # only ever single-steps the syscall; the rest of the word is restored.
    scratch = regs.rip & ~0x7
    patched = False
    original_word = 0
    return_value = 0

    try:
        original_word = _peek_word(pid, scratch)
        _poke_word(pid, scratch, (original_word & ~0xFFFF) | SYSCALL_OPCODE)
        patched = True

        regs.rax = SYS_CLOSE
        regs.rdi = fd
        regs.rip = scratch
        _set_regs(pid, regs)

        _call(PTRACE_SINGLESTEP, pid)
        if not _wait_stop(pid, timeout):
            raise DetachConflict("timed out waiting for the injected close() syscall")

        after = _get_regs(pid)
        return_value = ctypes.c_long(after.rax).value
    finally:
        if patched:
            try:
                _poke_word(pid, scratch, original_word)
            except OSError:
                pass
        try:
            _set_regs(pid, saved)
        except OSError:
            pass

    if return_value < 0:
        error = -return_value
        if error == errno.EBADF:
            raise DetachConflict("the descriptor was already closed")
        raise DetachError(
            f"injected close({fd}) failed: {os.strerror(error)} (errno {error})"
        )


def terminate_process(pid: int, *, force: bool = False) -> None:
    """Send SIGTERM (or SIGKILL) after the same basic safety checks."""
    if pid <= 1:
        raise DetachError("refusing to signal pid 1")
    if pid == os.getpid():
        raise DetachError("refusing to signal hndl itself")
    stat = procfs.read_stat("/proc", pid)
    if stat is None:
        raise DetachError("process no longer exists")
    if stat.state in {"Z", "X", "x"}:
        raise DetachError("process is already dead")
    if pid == 2 or stat.ppid == 2:
        raise DetachError("refusing to signal a kernel thread")
    try:
        os.kill(pid, signal.SIGKILL if force else signal.SIGTERM)
    except OSError as exc:
        raise DetachError(f"kill({pid}) failed: {exc.strerror}") from exc
