"""The rooms and the jobs of custody, on their side: what runs inside the transient units that the gate asks systemd for.

A room is a unit of systemd without network, with its own /tmp and with the system read-only, where only the folder in
custody can be written. Its main process belongs to Arx: it owns the terminal, counts what it shows and speaks with the
gate and with `arx custody work`. The person's shell runs in a cgroup of its own below it, with their user and without
any capability; that cgroup is the one the kernel lets open the folder, so the main process never has access to it and
can go back to the gate after a restart.

A job is a unit that opens one file with the user of whoever asked for it: to take its fingerprint (hash), or to leave
the signed copy in memory (copy). Neither decides anything: the gate says what each one is for."""
from __future__ import annotations

import contextlib
import errno
import fcntl
import hashlib
import json
import os
import re
import signal
import socket
import stat
import struct
import sys
import termios
import time

from arx import fdwait, textio
from arx.modules.custody import LEASE, LINE_MAX, OPENING_S, ORPHAN_S, USE_S

SUB = "room"                  # the cgroup of the shell, below the one of the unit
ACCEPT_S = 30                 # for the terminal of whoever asked to connect
STOP_S = 10                   # what systemd waits for a room: longer than what the room itself waits (END_S)
END_S = 5                     # from closing the terminal to ending what is left
AGAIN_S = 2.0                 # between two tries to go back to the gate
BEAT_S = 10.0                 # what ran and what was opened is told at this pace
CHUNK = 16 << 10
FRAME_MAX = 1 << 20
MARKS_MAX = 64
PATHS_MAX = 400               # programs and files told of one room
NOBODY = 65534
# fanotify (uapi/linux/fanotify.h)
FAN_CLOEXEC, FAN_NONBLOCK, FAN_CLASS_NOTIF = 0x1, 0x2, 0
FAN_MARK_ADD, FAN_MARK_MOUNT = 0x1, 0x10
FAN_OPEN, FAN_OPEN_EXEC = 0x20, 0x1000
AT_FDCWD = -100
# mounts that hold no programs
NO_PROGRAMS = {"proc", "sysfs", "cgroup", "cgroup2", "devpts", "devtmpfs", "mqueue", "securityfs", "debugfs", "tracefs",
               "bpf", "pstore", "configfs", "fusectl", "hugetlbfs", "efivarfs", "autofs", "binfmt_misc", "nsfs", "rpc_pipefs"}
_TERM = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._-]{0,63}$")
_LANG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9@._-]{0,63}$")


# ── the units ────────────────────────────────────────────────────────────────
def unit_name(mode: str, rid: str) -> str:
    return {"room": f"arx-custody-{rid}.service", "hash": f"arx-custody-job-{rid}.service",
            "copy": f"arx-custody-out-{rid}.service"}[mode]


def socket_path(rid: str) -> str:
    return f"/run/arx-custody-{rid}/sock"


def _caps(*names: int) -> tuple:
    return "t", sum(1 << n for n in names)


CAP_CHOWN, CAP_DAC_OVERRIDE, CAP_DAC_READ_SEARCH, CAP_FOWNER, CAP_KILL, CAP_SETGID, CAP_SETUID = 0, 1, 2, 3, 5, 6, 7
CAP_SYS_PTRACE, CAP_SYS_ADMIN = 19, 21


def _exec(*args: str) -> tuple:
    from arx.modules import service
    argv = [*service.arx_command(), "custody", *args]
    return "a(sasb)", [(argv[0], argv, False)]


def _common(what: str) -> list:
    yes = ("b", True)
    return [
        ("Description", ("s", what)), ("Type", ("s", "exec")), ("CollectMode", ("s", "inactive-or-failed")),
        ("StandardInput", ("s", "null")), ("StandardOutput", ("s", "journal")), ("StandardError", ("s", "journal")),
        ("ProtectSystem", ("s", "strict")), ("PrivateNetwork", yes), ("PrivateIPC", yes), ("PrivateDevices", yes),
        ("ProtectProc", ("s", "invisible")), ("ProtectKernelTunables", yes), ("ProtectKernelModules", yes),
        ("ProtectKernelLogs", yes), ("ProtectClock", yes), ("ProtectHostname", yes), ("LockPersonality", yes),
        ("NoNewPrivileges", yes), ("RestrictSUIDSGID", yes), ("RestrictRealtime", yes), ("RestrictNamespaces", ("t", 0)),
        ("SystemCallArchitectures", ("as", ["native"])), ("KeyringMode", ("s", "private")),
        # one byte, and not none: with none the kernel still gives the memory to a program that collects core dumps
        ("LimitCORE", ("t", 1)), ("LimitCORESoft", ("t", 1)),
        ("KillMode", ("s", "control-group")), ("TimeoutStopUSec", ("t", STOP_S * 1_000_000)),
        ("RuntimeDirectoryMode", ("u", 0o700)),
    ]


def room_props(rid: str, path: str, is_dir: bool, account: str) -> list:
    """What systemd is asked for a room."""
    tmpfs = [(p, f"mode=1777,nosuid,nodev,size={size}") for p, size in
             (("/tmp", "512M"), ("/var/tmp", "512M"), ("/dev/shm", "256M"))]
    return [
        *_common(f"Arx: custody room {rid}"), ("ExecStart", _exec("__room", rid)),
        ("RuntimeDirectory", ("as", [f"arx-custody-{rid}"])),
        ("ProtectHome", ("s", "read-only")), ("ReadWritePaths", ("as", [path])), ("TemporaryFileSystem", ("a(ss)", tmpfs)),
        ("RestrictAddressFamilies", ("(bas)", (True, ["AF_UNIX", "AF_INET", "AF_INET6", "AF_NETLINK"]))),
        ("SystemCallFilter", ("(bas)", (False, ["@keyring", "@module", "@reboot", "@swap", "@raw-io", "bpf",
                                                "perf_event_open", "userfaultfd", "io_uring_setup", "io_uring_enter",
                                                "io_uring_register", "kcmp", "process_madvise"]))),
        ("SystemCallErrorNumber", ("i", 1)),
        ("CapabilityBoundingSet", _caps(CAP_CHOWN, CAP_DAC_OVERRIDE, CAP_DAC_READ_SEARCH, CAP_KILL, CAP_SETGID, CAP_SETUID,
                                        CAP_SYS_PTRACE, CAP_SYS_ADMIN)),
        ("Delegate", ("b", True)), ("SendSIGHUP", ("b", True)), ("TasksMax", ("t", 1024)), ("OOMScoreAdjust", ("i", 300)),
    ]


def job_props(rid: str, mode: str, account: str) -> list:
    """What systemd is asked for a job. The copy lives in the unit's own folder in memory, and goes with it."""
    unit = unit_name(mode, rid)[:-len(".service")]
    return [
        *_common(f"Arx: custody {'fingerprint' if mode == 'hash' else 'copy'} {rid}"),
        ("ExecStart", _exec("__job", mode, rid)), ("RuntimeDirectory", ("as", [unit])),
        ("ProtectHome", ("s", "read-only")), ("PrivateTmp", ("b", True)),
        ("RestrictAddressFamilies", ("(bas)", (True, ["AF_UNIX"]))),
        ("CapabilityBoundingSet", _caps(CAP_CHOWN, CAP_DAC_OVERRIDE, CAP_DAC_READ_SEARCH, CAP_FOWNER, CAP_SETGID, CAP_SETUID,
                                        CAP_SYS_PTRACE)),
        ("RuntimeMaxUSec", ("t", (USE_S + 2 * OPENING_S) * 1_000_000)), ("TasksMax", ("t", 16)),
    ]


# ── the gate ─────────────────────────────────────────────────────────────────
class Gate:
    """The connection with the gate: a line of JSON each way."""

    def __init__(self, sock: socket.socket):
        self.sock, self.buf, self.late = sock, bytearray(), []

    def fileno(self) -> int:
        return self.sock.fileno()

    def say(self, d: dict) -> bool:
        try:
            self.sock.sendall((json.dumps(d) + "\n").encode())
            return True
        except (OSError, ValueError):
            return False

    def lines(self) -> list[dict] | None:
        """What came in, whole; None if there is nobody at the other end."""
        if self.late:
            late, self.late = self.late, []
            return late
        try:
            got = self.sock.recv(65536)
        except (TimeoutError, BlockingIOError, InterruptedError):
            return []
        except OSError:
            return None
        if not got:
            return None
        self.buf += got
        out = []
        while (nl := self.buf.find(b"\n")) >= 0:
            raw = bytes(self.buf[:nl])
            del self.buf[:nl + 1]
            try:
                d = json.loads(raw)
            except (ValueError, RecursionError):
                return None
            if not isinstance(d, dict):
                return None
            out.append(d)
        return None if len(self.buf) > LINE_MAX else out

    def one(self, timeout: float) -> dict | None:
        """The next line; None if it does not come in time."""
        until = time.monotonic() + timeout
        while (left := until - time.monotonic()) > 0:
            if not fdwait.readable(self.sock, left):
                return None
            got = self.lines()
            if got is None:
                return None
            if got:
                self.late = got[1:]
                return got[0]
        return None

    def close(self) -> None:
        with contextlib.suppress(OSError):
            self.sock.close()


def to_gate(timeout: float = 5.0) -> Gate | None:
    """A connection with the gate that systemd runs, and with nobody else. None if there is none now."""
    from arx.modules import selfprotect
    main = selfprotect._main_pid("arx-gate.service")
    if main is None and selfprotect._capless():
        main = selfprotect.capless_main_pid("arx-gate.service")
    if main is None:
        return None
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.settimeout(timeout)
        s.connect(selfprotect.SOCK)
        peer = selfprotect._peer_pid(s)
        if peer is not None and (peer == main or selfprotect._still_the_gate(peer)):
            return Gate(s)
    except (OSError, ValueError):
        pass
    s.close()
    return None


def join(rid: str, what: str, timeout: float = 5.0) -> tuple[Gate, dict] | None:
    """Presents itself to the gate. (connection, what the gate says it is for); None if it does not know it."""
    gate = to_gate(timeout)
    if gate is None:
        return None
    r = gate.one(timeout) if gate.say({"op": "custody_join", "id": rid, "what": what}) else None
    if not r or not r.get("ok"):
        gate.close()
        return None
    return gate, r


# ── the terminal at the other end ────────────────────────────────────────────
class Wire:
    """Frames with `arx custody work`: a letter, the size and the content. H who it is (terminal, language, size), D
    data, W size of the window, N a notice (JSON), E the end (JSON). Nothing blocks: what does not fit waits."""

    def __init__(self, sock: socket.socket):
        self.sock, self.buf, self.out, self.gone = sock, bytearray(), bytearray(), False
        sock.setblocking(False)

    def fileno(self) -> int:
        return self.sock.fileno()

    def put(self, kind: bytes, data: bytes) -> None:
        self.out += kind + struct.pack(">I", len(data)) + data
        self.flush()

    def flush(self) -> None:
        while self.out and not self.gone:
            try:
                n = self.sock.send(self.out[:65536])
            except (BlockingIOError, InterruptedError):
                return
            except OSError:
                self.gone = True
                return
            del self.out[:n]

    def drain(self, timeout: float) -> None:
        until = time.monotonic() + timeout
        while self.out and not self.gone and (left := until - time.monotonic()) > 0:
            fdwait.wait((), [self.sock], left)
            self.flush()

    def frames(self) -> list[tuple[bytes, bytes]]:
        try:
            got = self.sock.recv(65536)
        except (BlockingIOError, InterruptedError):
            return []
        except OSError:
            got = b""
        if not got:
            self.gone = True
            return []
        self.buf += got
        out = []
        while len(self.buf) >= 5:
            size = struct.unpack(">I", self.buf[1:5])[0]
            if size > FRAME_MAX:
                self.gone = True
                break
            if len(self.buf) < 5 + size:
                break
            out.append((bytes(self.buf[:1]), bytes(self.buf[5:5 + size])))
            del self.buf[:5 + size]
        return out

    def close(self) -> None:
        with contextlib.suppress(OSError):
            self.sock.close()


def hello(data: bytes) -> dict:
    """What the terminal says about itself; only what is safe to put in the environment of the shell."""
    try:
        d = json.loads(data)
    except (ValueError, RecursionError):
        d = None
    d = d if isinstance(d, dict) else {}
    out = {"size": size_of(d.get("size"))}
    if _TERM.match(str(d.get("term") or "")):
        out["term"] = d["term"]
    if _LANG.match(str(d.get("lang") or "")):
        out["lang"] = d["lang"]
    return out


def size_of(x) -> tuple[int, int] | None:
    try:
        rows, cols = (int(v) for v in x)
    except (TypeError, ValueError):
        return None
    return (rows, cols) if 0 < rows < 1000 and 0 < cols < 2000 else None


def resize(master: int, size) -> None:
    if size is not None:
        with contextlib.suppress(OSError):
            fcntl.ioctl(master, termios.TIOCSWINSZ, struct.pack("HHHH", size[0], size[1], 0, 0))


# ── the budget, on this side ─────────────────────────────────────────────────
class Meter:
    """What may still be shown. The gate gives it in parts: with none left, the terminal is not read."""

    def __init__(self):
        self.credit, self.asked, self.until = 0, False, float("-inf")

    def paused(self, now: float) -> bool:
        return self.asked or now < self.until

    def granted(self, d: dict, now: float) -> str | None:
        """The answer of the gate; the notice to give, if any."""
        self.asked = False
        n = d.get("lease")
        self.credit += n if type(n) is int and 0 < n <= LEASE else 0
        wait = d.get("resume_in")
        if self.credit <= 0:
            fresh = now >= self.until
            self.until = now + (wait if type(wait) in (int, float) and 0 < wait <= 86400 else 60)
            return "full" if fresh else None
        return "warn" if d.get("warn") else None


# ── the room ─────────────────────────────────────────────────────────────────
class Session:
    """The terminal of a room while it is open. `again` goes back to the gate after it was restarted; `shell` tells
    whether the shell ended (its code) or None."""

    def __init__(self, master: int, wire: Wire, gate, watch: int, wake: int, shell, again, orphan_s: float = ORPHAN_S):
        self.master, self.wire, self.gate, self.watch, self.wake = master, wire, gate, watch, wake
        self.shell, self.again, self.orphan_s = shell, again, orphan_s
        self.meter, self.typed, self.told = Meter(), bytearray(), {"programs": set(), "files": set()}
        self.new: dict[str, list] = {"programs": [], "files": []}
        self.seen_buf = bytearray()
        self.alone: float | None = None if gate is not None else time.monotonic()
        self.tried = float("-inf")
        self.beat = time.monotonic()
        self.stop: str | None = None       # why it ends
        self.code: int | None = None
        os.set_blocking(master, False)

    def notice(self, code: str, **more) -> None:
        self.wire.put(b"N", json.dumps({"code": code, **more}).encode())

    def lost(self) -> None:
        if self.gate is not None:
            self.gate.close()
        self.gate, self.meter.asked = None, False
        if self.alone is None:
            self.alone = time.monotonic()
            self.notice("alone", left=int(self.orphan_s))

    def back(self, now: float) -> None:
        if now - self.tried < AGAIN_S:
            return
        self.tried = now
        self.gate = self.again()
        if self.gate is not None:
            self.alone = None
            self.notice("back")
        elif now - self.alone > self.orphan_s:
            self.stop = "gate"

    def tell(self) -> None:
        """What ran and what was opened since the last time."""
        if self.gate is None or not any(self.new.values()):
            return
        say = {k: v[:50] for k, v in self.new.items() if v}
        if self.gate.say(say):
            for k in say:
                del self.new[k][:50]
        else:
            self.lost()

    def saw(self, data: bytes) -> None:
        """Lines of the one that watches: x or f, and the path."""
        self.seen_buf += data
        while (nl := self.seen_buf.find(b"\0")) >= 0:
            line = bytes(self.seen_buf[:nl])
            del self.seen_buf[:nl + 1]
            k = "programs" if line[:1] == b"x" else "files"
            path = line[1:].decode("utf-8", "replace")[:300]
            if path and path not in self.told[k] and len(self.told[k]) < PATHS_MAX:
                self.told[k].add(path)
                self.new[k].append(path)

    def from_gate(self, now: float) -> None:
        got = self.gate.lines()
        if got is None:
            self.lost()
            return
        for d in got:
            if d.get("close"):
                self.stop = str(d["close"])
            elif "lease" in d:
                code = self.meter.granted(d, now)
                if code:
                    self.notice(code, left=max(0, int(self.meter.until - now)))

    def from_person(self) -> None:
        for kind, data in self.wire.frames():
            if kind == b"D":
                self.typed += data
            elif kind == b"W":
                try:
                    resize(self.master, size_of(json.loads(data)))
                except (ValueError, RecursionError):
                    pass
        self.type()

    def type(self) -> None:
        while self.typed:
            try:
                n = os.write(self.master, self.typed[:4096])
            except (BlockingIOError, InterruptedError):
                return
            except OSError:
                self.typed.clear()
                return
            del self.typed[:n]

    def show(self) -> bool:
        """What the terminal has to show, as far as the budget goes. False: nothing else will come."""
        if self.meter.credit <= 0:
            if self.gate is not None and not self.meter.asked:
                self.meter.asked = self.gate.say({"lease": LEASE})
                if not self.meter.asked:
                    self.lost()
            return True
        try:
            data = os.read(self.master, min(CHUNK, self.meter.credit))
        except (BlockingIOError, InterruptedError):
            return True
        except OSError:                    # EIO: nobody has the terminal open
            return False
        if not data:
            return False
        self.meter.credit -= len(data)
        self.wire.put(b"D", data)
        return True

    def turn(self) -> None:
        now = time.monotonic()
        if self.gate is None:
            self.back(now)
            if self.stop:
                return
        reads: list = [self.wake]
        if self.watch >= 0:
            reads.append(self.watch)
        if self.gate is not None:
            reads.append(self.gate)
        if len(self.typed) < FRAME_MAX:
            reads.append(self.wire)
        can_show = not self.wire.out and not self.meter.paused(now) and (self.gate is not None or self.meter.credit > 0)
        if can_show:
            reads.append(self.master)
        writes: list = [self.wire] if self.wire.out else []
        if self.typed:
            writes.append(self.master)
        ended = self.code is not None
        wait = 0.0 if ended and can_show else min(1.0, max(0.05, self.meter.until - now)) if now < self.meter.until else 1.0
        r, w = fdwait.wait(reads, writes, wait)
        if self.wake in r:
            with contextlib.suppress(OSError):
                if b"T" in os.read(self.wake, 512):
                    self.stop = "stopped"
        if self.watch in r:
            data = b""
            with contextlib.suppress(OSError):
                data = os.read(self.watch, 65536)
            if data:
                self.saw(data)
            else:
                self.watch = -1
        if self.gate is not None and self.gate in r:
            self.from_gate(now)
        if self.wire in w:
            self.wire.flush()
        if self.wire in r:
            self.from_person()
        if self.master in w:
            self.type()
        if self.master in r and not self.show():
            self.stop = self.stop or "closed"
        if self.wire.gone:
            self.stop = self.stop or "left"
        if self.code is None:
            self.code = self.shell()
        elif self.master not in r and (can_show or now < self.meter.until or self.gate is None) and not self.wire.out:
            self.stop = self.stop or "closed"      # the shell ended and there is nothing else to show
        if now - self.beat >= BEAT_S:
            self.beat = now
            self.tell()

    def run(self) -> str:
        if self.gate is not None and getattr(self.gate, "late", None):
            self.from_gate(time.monotonic())
        while self.stop is None:
            self.turn()
        return self.stop

    def finish(self) -> None:
        """The last things for the gate and for the terminal."""
        if self.watch >= 0:
            with contextlib.suppress(OSError):
                while fdwait.readable(self.watch):
                    data = os.read(self.watch, 65536)
                    if not data:
                        break
                    self.saw(data)
        for _ in range(2 * PATHS_MAX // 50 + 1):
            self.tell()
        if self.gate is not None:
            self.gate.say({"done": 1, "unused": self.meter.credit})
        self.wire.put(b"E", json.dumps({"why": self.stop, "code": self.code}).encode())
        self.wire.drain(2)


def end_of(pid: int) -> int | None:
    """The code the shell ended with; None while it runs."""
    try:
        got, status = os.waitpid(pid, os.WNOHANG)
    except ChildProcessError:
        return 0
    if got != pid:
        return None
    return os.waitstatus_to_exitcode(status)


def shell_of(uid: int, shells: str = "/etc/shells") -> tuple:
    """(account of the system, the shell to run)."""
    import pwd
    pw = pwd.getpwuid(uid)
    good = set()
    with contextlib.suppress(OSError), open(shells, encoding="utf-8", errors="surrogateescape", newline="\n") as f:
        good = {ln.strip() for ln in f.read().split("\n") if ln.startswith("/")}
    for sh in (pw.pw_shell, "/bin/bash", "/bin/sh"):
        if sh and (sh in good or sh == "/bin/sh") and os.access(sh, os.X_OK):
            return pw, sh
    return pw, "/bin/sh"


def environment(rid: str, pw, shell: str, hi: dict) -> dict:
    """HOME is the /tmp of the room: the one of the person is read-only in there, and nothing kept in it runs in a room."""
    env = {"PATH": "/usr/local/bin:/usr/bin:/bin:/usr/local/sbin:/usr/sbin:/sbin", "HOME": "/tmp", "USER": pw.pw_name,
           "LOGNAME": pw.pw_name, "SHELL": shell, "TERM": hi.get("term") or "vt100", "TMPDIR": "/tmp",
           "ARX_CUSTODY_ROOM": rid}
    if hi.get("lang"):
        env["LANG"] = hi["lang"]
    return env


def _close_all(keep: set) -> None:
    for fd in [int(x) for x in os.listdir("/proc/self/fd" if os.path.isdir("/proc/self/fd") else "/dev/fd")]:
        if fd not in keep:
            with contextlib.suppress(OSError):
                os.close(fd)


def become(pw) -> None:
    """The user of the person, for good: without root and without capabilities."""
    os.initgroups(pw.pw_name, pw.pw_gid)
    os.setresgid(pw.pw_gid, pw.pw_gid, pw.pw_gid)
    os.setresuid(pw.pw_uid, pw.pw_uid, pw.pw_uid)


def _defaults() -> None:
    signal.set_wakeup_fd(-1)
    for s in (signal.SIGINT, signal.SIGPIPE, signal.SIGCHLD, signal.SIGTERM, signal.SIGHUP, signal.SIGXFSZ):
        signal.signal(s, signal.SIG_DFL)


def start_shell(go: int, slave: int, argv: list[str], env: dict, cwd: str, pw) -> int:
    """The shell, in its own process and waiting for `go` to say it can start."""
    pid = os.fork()
    if pid:
        return pid
    try:
        _defaults()
        os.setsid()
        fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
        for fd in (0, 1, 2):
            os.dup2(slave, fd)
        if slave > 2:
            os.close(slave)
        _close_all({0, 1, 2, go})
        if pw is not None:
            with contextlib.suppress(OSError):     # what it does is that person's, also for the audit of the kernel
                textio.kernel_set("/proc/self/loginuid", pw.pw_uid)
            become(pw)
        if os.read(go, 1) != b"g":
            os._exit(0)
        os.close(go)
        try:
            os.chdir(cwd)
        except OSError:
            os.chdir("/")
        os.execve(argv[0], [os.path.basename(argv[0]), *argv[1:]], env)
    except BaseException as e:  # noqa: BLE001 - this process only becomes the shell, or ends
        with contextlib.suppress(OSError):
            os.write(2, f"arx: {e}\r\n".encode("utf-8", "replace"))
    os._exit(127)


# ── what runs and what is opened ─────────────────────────────────────────────
def mounts(text: str) -> list[str]:
    """The mounts where there can be programs, of a /proc/self/mountinfo."""
    out: list[str] = []
    for line in text.split("\n"):
        left, _, right = line.partition(" - ")
        f, g = left.split(" "), right.split(" ")
        if len(f) < 6 or not g or g[0] in NO_PROGRAMS or "noexec" in f[5].split(","):
            continue
        path = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), f[4])
        if path not in out:
            out.append(path)
    return out


def listen(root: str) -> int:
    """A fanotify of what is opened in the folder and of what is run, only in this mount namespace. OSError if the
    kernel does not give it."""
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    libc.fanotify_mark.argtypes = [ctypes.c_int, ctypes.c_uint, ctypes.c_uint64, ctypes.c_int, ctypes.c_char_p]
    # The number of O_LARGEFILE is not the same on every architecture: the one of this Python, never a written one.
    fd = libc.fanotify_init(FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_NONBLOCK,
                            os.O_RDONLY | getattr(os, "O_LARGEFILE", 0) | os.O_CLOEXEC)
    if fd < 0:
        n = ctypes.get_errno()
        raise OSError(n, os.strerror(n), "fanotify_init")
    if libc.fanotify_mark(fd, FAN_MARK_ADD | FAN_MARK_MOUNT, FAN_OPEN | FAN_OPEN_EXEC, AT_FDCWD, os.fsencode(root)) != 0:
        n = ctypes.get_errno()
        os.close(fd)
        raise OSError(n, os.strerror(n), root)
    with open("/proc/self/mountinfo", encoding="utf-8", errors="surrogateescape", newline="\n") as f:
        text = f.read()
    for path in mounts(text)[:MARKS_MAX]:
        libc.fanotify_mark(fd, FAN_MARK_ADD | FAN_MARK_MOUNT, FAN_OPEN_EXEC, AT_FDCWD, os.fsencode(path))
    return fd


def start_watcher(fan: int, root: str) -> tuple[int, int]:
    """(process, where its lines arrive). It is in the cgroup of the shell, because reading what happened opens it; it
    has no privilege left and only writes paths."""
    r, w = os.pipe()
    pid = os.fork()
    if pid:
        os.close(w)
        return pid, r
    try:
        _defaults()
        signal.signal(signal.SIGHUP, signal.SIG_IGN)
        _close_all({fan, w})
        if os.geteuid() == 0:
            os.setgroups([])
            os.setresgid(NOBODY, NOBODY, NOBODY)
            os.setresuid(NOBODY, NOBODY, NOBODY)
        _tell_opened(fan, w, root)
    except BaseException:  # noqa: BLE001 - the main process sees that its lines ended
        os._exit(1)
    os._exit(0)


def _tell_opened(fan: int, w: int, root: str) -> None:
    from arx.modules import filewatch
    said: set = set()
    inside = root.rstrip("/") + "/"
    while True:
        fdwait.readable(fan, None)
        try:
            data = os.read(fan, 8192)
        except (BlockingIOError, InterruptedError, PermissionError, FileNotFoundError):
            continue
        for mask, fd, _pid in filewatch.parse(data):
            if fd < 0:
                continue
            try:
                path = os.readlink(f"/proc/self/fd/{fd}")
            except OSError:
                path = ""
            os.close(fd)
            for on, k in ((mask & FAN_OPEN_EXEC, b"x"), (path == root or path.startswith(inside), b"f")):
                if on and path and (k, path) not in said and len(said) < 4 * PATHS_MAX:
                    said.add((k, path))
                    os.write(w, k + os.fsencode(path)[:2000] + b"\0")


# ── entering ─────────────────────────────────────────────────────────────────
def own_terminals() -> None:
    """Its own /dev/pts: the terminal of the room is not among those of the server."""
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.mount(b"devpts", b"/dev/pts", b"devpts", ctypes.c_ulong(2 | 8),       # MS_NOSUID | MS_NOEXEC
                  b"newinstance,ptmxmode=0666,mode=0620") != 0:
        n = ctypes.get_errno()
        raise OSError(n, os.strerror(n), "/dev/pts")


def own_cgroup() -> str:
    """The cgroup of the shell, new, below the one of this unit."""
    with open("/proc/self/cgroup", encoding="utf-8", errors="surrogateescape", newline="\n") as f:
        at = next(ln[3:] for ln in f.read().split("\n") if ln.startswith("0::/"))
    from arx.modules import selfprotect
    unit = selfprotect.CGROUP_ROOT + at
    fd = selfprotect._cg_opendir(unit)
    try:
        os.mkdir(SUB, 0o755, dir_fd=fd)
    finally:
        os.close(fd)
    return f"{unit}/{SUB}"


def accept(rid: str, cli: list, timeout: float = ACCEPT_S) -> socket.socket | None:
    """The terminal of whoever asked for the room: that process and no other."""
    from arx.modules import selfprotect
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        path = socket_path(rid)
        s.bind(path)
        os.chmod(path, 0o600)
        s.listen(4)
        until = time.monotonic() + timeout
        try:
            while (left := until - time.monotonic()) > 0:
                s.settimeout(left)
                try:
                    c, _ = s.accept()
                except TimeoutError:
                    break
                pid = selfprotect._peer_pid(c)
                if pid == cli[0] and (selfprotect._stat(pid) or (None, None))[1] == cli[1]:
                    return c
                c.close()
        finally:
            with contextlib.suppress(OSError):
                os.unlink(path)
    return None


def first(wire: Wire, timeout: float = 10.0) -> dict:
    """The first frame of the terminal, that sends nothing else until the room is open."""
    until = time.monotonic() + timeout
    while not wire.gone and (left := until - time.monotonic()) > 0:
        if fdwait.readable(wire, left):
            for kind, data in wire.frames():
                if kind == b"H":
                    return hello(data)
    return hello(b"")


def refuse(wire: Wire, why: str, detail: str = "") -> int:
    wire.put(b"E", json.dumps({"why": why, "detail": detail[:400]}).encode())
    wire.drain(2)
    return 1


def room(rid: str) -> int:
    """The main process of a room (ExecStart of its unit)."""
    from arx.modules import selfprotect
    got = join(rid, "room")
    if got is None or got[1].get("again"):
        print("arx: this room is not of the gate", file=sys.stderr)
        return 1
    gate, job = got
    conn = accept(rid, job["cli"])
    if conn is None:
        return 1
    wire = Wire(conn)
    hi = first(wire)
    wake, waker = os.pipe()
    os.set_blocking(waker, False)

    def on(sig, _frame):
        with contextlib.suppress(OSError):
            os.write(waker, b"T" if sig == signal.SIGTERM else b"c")
    for s in (signal.SIGTERM, signal.SIGCHLD):
        signal.signal(s, on)
    signal.signal(signal.SIGPIPE, signal.SIG_IGN)
    root = job["root"]
    try:
        pw, sh = shell_of(int(job["uid"]))
        fan = listen(root)
        own_terminals()
        master, slave = os.openpty()
        os.fchown(slave, pw.pw_uid, -1)
        resize(master, hi["size"])
        at = own_cgroup()
        go_r, go_w = os.pipe()
        pid = start_shell(go_r, slave, [sh], environment(rid, pw, sh, hi), root if job.get("dir", True) else os.path.dirname(root),
                          pw)
        os.close(slave)
        os.close(go_r)
        _watcher, watch = start_watcher(fan, root)
        os.close(fan)
        for p in (pid, _watcher):
            selfprotect._cg_put(f"{at}/cgroup.procs", str(p))
    except (OSError, KeyError, ValueError, StopIteration) as e:
        return refuse(wire, "start", str(e))
    said = gate.one(OPENING_S) if gate.say({"ready": 1}) else None
    if not said or not said.get("open"):
        return refuse(wire, "kernel" if said else "gate", str((said or {}).get("detail") or ""))
    wire.put(b"N", json.dumps({"code": "open", "id": rid, "limits": said.get("limits")}).encode())
    os.write(go_w, b"g")
    os.close(go_w)

    def again():
        r = join(rid, "room", 3.0)
        if r is None:
            return None
        if r[1].get("again"):
            return r[0]
        r[0].close()
        return None
    s = Session(master, wire, gate, watch, wake, lambda: end_of(pid), again)
    s.run()
    hang_up(s, pid)
    return 0


def hang_up(s: Session, pid: int, wait: float = END_S) -> None:
    """The end: the terminal goes away (whoever is in it gets SIGHUP), and what is left has a moment to end."""
    with contextlib.suppress(OSError):
        os.close(s.master)
    until = time.monotonic() + wait
    while s.code is None and time.monotonic() < until:
        s.code = end_of(pid)
        if s.code is None:
            time.sleep(0.05)
    s.finish()


# ── the jobs ─────────────────────────────────────────────────────────────────
@contextlib.contextmanager
def as_user(uid: int):
    """What is opened inside, with the permissions of that user."""
    if os.geteuid() != 0:
        yield
        return
    import pwd
    pw = pwd.getpwuid(uid)
    groups, gid = os.getgroups(), os.getegid()
    os.initgroups(pw.pw_name, pw.pw_gid)
    os.setegid(pw.pw_gid)
    os.seteuid(uid)
    try:
        yield
    finally:
        os.seteuid(0)
        os.setegid(gid)
        os.setgroups(groups)


def open_file(job: dict) -> int:
    """The file, from the folder in custody and one name at a time, without following a link. OSError if it cannot be."""
    root, path = job["root"], job["path"]
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    names = [] if path == root else path[len(root.rstrip("/")) + 1:].split("/")
    if path != root and not path.startswith(root.rstrip("/") + "/") or any(n in ("", ".", "..") for n in names):
        raise OSError(errno.EINVAL, os.strerror(errno.EINVAL), path)
    fd = os.open(root, flags | (os.O_DIRECTORY if names else 0))
    try:
        st = os.fstat(fd)
        if (st.st_dev, st.st_ino) != (job["dev"], job["ino"]):
            raise OSError(errno.ESTALE, os.strerror(errno.ESTALE), root)
        for i, n in enumerate(names):
            below = os.open(n, flags | (os.O_DIRECTORY if i < len(names) - 1 else 0), dir_fd=fd)
            os.close(fd)
            fd = below
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, os.strerror(errno.EINVAL), path)
        return fd
    except BaseException:
        os.close(fd)
        raise


def through(fd: int, most: int, out: int | None = None) -> tuple[str, int]:
    """(sha256, bytes) of what is read, and written to `out` if there is one."""
    h, n = hashlib.sha256(), 0
    while data := os.read(fd, 1 << 20):
        n += len(data)
        if n > most:
            raise OSError(errno.EFBIG, os.strerror(errno.EFBIG))
        h.update(data)
        view = memoryview(data)
        while out is not None and view:
            view = view[os.write(out, view):]
    return h.hexdigest(), n


def _not_open(e: Exception) -> str:
    return "away" if getattr(e, "errno", None) == errno.ESTALE else "open"


def fingerprint(job: dict) -> dict:
    try:
        with as_user(int(job["uid"])):
            fd = open_file(job)
    except (OSError, KeyError) as e:
        return {"error": _not_open(e)}
    try:
        sha, n = through(fd, int(job["max"]))
        return {"sha256": sha, "size": n}
    except OSError:
        return {"error": "open"}
    finally:
        os.close(fd)


def copy_out(job: dict, folder: str) -> dict:
    """The signed content, and only it, in the folder of the job: what is not the same is not left there."""
    try:
        with as_user(int(job["uid"])):
            fd = open_file(job)
    except (OSError, KeyError) as e:
        return {"error": _not_open(e)}
    dest = os.path.join(folder, os.path.basename(job["path"]))
    good = False
    try:
        out = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o400)
        try:
            sha, n = through(fd, int(job["max"]), out)
            if (sha, n) != (job["sha256"], job["size"]):
                return {"error": "changed"}
            if os.geteuid() == 0:
                os.fchown(out, int(job["uid"]), -1)
        finally:
            os.close(out)
        if os.geteuid() == 0:
            os.chown(folder, int(job["uid"]), -1)
        good = True
        return {"out": dest}
    except OSError as e:
        return {"error": "changed" if e.errno == errno.EFBIG else "space" if e.errno in (errno.ENOSPC, errno.ENOMEM) else "job"}
    finally:
        os.close(fd)
        if not good:
            with contextlib.suppress(OSError):
                os.unlink(dest)


def job(mode: str, rid: str) -> int:
    """The main process of a job (ExecStart of its unit). The copy goes with the unit: it stays while this runs."""
    if mode not in ("hash", "copy"):
        return 2
    got = join(rid, mode)
    if got is None:
        print("arx: this job is not of the gate", file=sys.stderr)
        return 1
    gate, d = got
    r = fingerprint(d) if mode == "hash" else copy_out(d, "/run/" + unit_name(mode, rid)[:-len(".service")])
    gate.say(r)
    if mode == "hash" or r.get("error"):
        gate.close()
        return 0
    keep = (gate.one(OPENING_S) or {}).get("keep")
    gate.close()
    time.sleep(max(1, min(int(keep), USE_S)) if type(keep) is int else USE_S)
    return 0
