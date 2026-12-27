"""Arx · sessexec — what login sessions run that can change the system (0.1.3, F2: the per-account action log).

The exec watcher (execfanwatch) already reads every exec notification and discards, after one read of its cgroup, the
ones that do not come from a service. For F2 it hands the ones from a login session (``user.slice/user-N.slice/
session-X.scope``) to `note()` first, which keeps only two kinds, so the exec storm of a build costs one readlink each:

  · a program that no package installs and that changes something: anything run from /tmp, /var/tmp, /dev/shm or
    /run/user, by anyone; and, run as root, anything outside the trees packages install (/usr, /bin, /sbin, /lib*);
  · the tools whose effect another source sees but cannot attribute: dpkg and rpm (the package log does not say who),
    systemctl (systemd enables and starts units itself, as PID 1), docker, podman and nerdctl (the engine starts the
    container), crontab.

For each one it reads, with the process pinned by a pidfd, its loginuid and audit session (the identity the kernel gives
at login, inherited through sudo and su), its effective uid and its start time, and the device and inode of the file
being executed (from the notification's own descriptor). The command line is read once the exec has completed: at
once if it already has, or from the netlink exec event (`observe_exec`). For the package tools, the exit time comes
from the netlink exit event (`observe_exit`): a package log line is attributed to the run that was alive when it was
written (dpkg and rpm hold their lock for the whole run, so there is never more than one).

Bounded: candidates (CANDIDATES_MAX), repeats of the same file by the same session within REPEAT_S (counted, not kept),
command lines (ARGV_MAX bytes) and package runs (RUNS_MAX). Nothing here acts or waits: the reader threads go on.
"""
from __future__ import annotations

import collections
import errno
import os
import re
import threading
import time

UNSET = 4294967295
CANDIDATES_MAX = 4096
ARGV_PENDING_MAX = 256
ARGV_MAX = 2048
ARGV_WAIT_S = 3.0          # a candidate whose command line never came is handed over without it after this
REPEAT_S = 600.0
REPEAT_MAX = 4096
RUNS_MAX = 256
RUN_KEEP_S = 3600.0        # an exited package run is kept this long for the package log that is read after it
SESSION_RE = re.compile(r"(?:^|/)user\.slice/user-(\d+)\.slice/(?:[^/]+\.slice/)*session-([A-Za-z0-9_.-]+)\.scope"
                        r"(?:/|$)")
TOOLS = {"dpkg": "pkg", "rpm": "pkg", "systemctl": "svc", "docker": "ctr", "podman": "ctr", "nerdctl": "ctr",
         "crontab": "cron", "systemd-run": "run", "ssh": "ssh"}
SSH_WITH_VALUE = frozenset("BbcDEeFIiJLlmoPpRSWw")   # ssh(1): the options that take one
SSH_NOWHERE = frozenset("VQGO")      # and those that do not connect to a machine
TOOL_DIRS = ("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/local/bin/")
# where anyone can drop a program: run from here by any account, it is recorded
DROP_ZONES = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/", "/run/shm/")
# what packages install: run from here as root it is a packaged program (the collector still checks the package)
PACKAGE_TREES = ("/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/lib32/", "/usr/lib64/", "/usr/libx32/",
                 "/usr/libexec/", "/usr/share/", "/usr/games/", "/usr/include/", "/bin/", "/sbin/", "/lib/", "/lib32/",
                 "/lib64/", "/libx32/", "/snap/", "/nix/store/",
                 "/var/lib/dpkg/info/")   # dpkg's maintainer scripts: part of the package run

ENABLED = [True]           # actions.enabled: off, the readers' hooks return at once
_lock = threading.Lock()
# programs run from where anyone drops them can flood; the tools (systemctl, docker, crontab, package managers) are few
# and say on whose behalf something else wrote: two queues, so a flood of the first never pushes out the second. What
# a full queue drops is counted per account (the action log writes it as a sealed line)
_done: collections.deque = collections.deque(maxlen=CANDIDATES_MAX)
_done_tools: collections.deque = collections.deque(maxlen=CANDIDATES_MAX)
_dropped_by: collections.Counter = collections.Counter()
_argv_wait: collections.OrderedDict = collections.OrderedDict()   # pid → candidate waiting for its command line
_repeats: collections.OrderedDict = collections.OrderedDict()     # (dev, ino, ctime, loginuid, ses) → [first, n]
_runs: collections.OrderedDict = collections.OrderedDict()        # (pid, start) → package run
_runs_by_pid: dict[int, tuple] = {}
_tool_runs: collections.OrderedDict = collections.OrderedDict()   # (pid, start) → {"exit"}
_boot_runs: collections.OrderedDict = collections.OrderedDict()   # (pid, start) → a rebuild of what boots the server
BOOT_TOOLS = frozenset(f"/usr/{d}/{n}" for d in ("sbin", "bin") for n in (
    "update-initramfs", "mkinitramfs", "dracut", "update-grub", "update-grub2", "grub-mkconfig", "grub2-mkconfig",
    "grub-install", "grub2-install", "kernel-install", "installkernel", "dpkg-reconfigure", "mokutil", "bootctl"))
_stats = {"seen": 0, "kept": 0, "repeats": 0, "dropped": 0, "unpinned": 0, "gone": 0}


def _read(path: str, limit: int = 4096) -> bytes:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
    except OSError:
        return b""
    try:
        return os.read(fd, limit)
    except OSError:
        return b""
    finally:
        os.close(fd)


def _int(raw: bytes) -> int | None:
    try:
        return int(raw.strip() or b"x")
    except ValueError:
        return None


def _start(pid: int) -> int | None:
    raw = _read(f"/proc/{pid}/stat")
    try:
        return int(raw.rsplit(b")", 1)[1].split()[19])
    except (IndexError, ValueError):
        return None


def _boot_now() -> float:
    clock = getattr(time, "CLOCK_BOOTTIME", None)
    return time.clock_gettime(clock) if clock is not None else time.monotonic()


def session_of(cgroup: str) -> tuple[int, str] | None:
    """(uid of the slice, session id) when the cgroup is a login session scope."""
    m = SESSION_RE.search(cgroup or "")
    return (int(m.group(1)), m.group(2)) if m else None


def classify(exe: str, euid_of=None) -> str | None:
    """«file» (a program no package installs, run where it changes something), a tool class, or None. `euid_of()` is
    asked only when it decides (a program outside the package trees and the drop zones): one stat, not one per exec."""
    if not exe.startswith("/"):
        return None
    base = exe.rsplit("/", 1)[-1]
    if base in TOOLS and exe.startswith(TOOL_DIRS):
        return TOOLS[base]
    if exe.startswith(DROP_ZONES):
        return "file"
    if exe.startswith(PACKAGE_TREES):
        return None
    return "file" if euid_of is not None and euid_of() == 0 else None


def ssh_dest(argv: list[str]) -> str | None:
    """The machine an ssh goes to, as its command line says it (ssh(1)): `-o HostName=` before the name given. None if
    it goes nowhere or the line does not say it."""
    host, named, i = None, None, 1
    while i < len(argv):
        a = argv[i]
        i += 1
        if a == "--" and host is None:
            host = argv[i] if i < len(argv) else None
            break
        if not a.startswith("-") or a == "-":
            if host is not None:
                break          # from here on, the remote command
            host = a
            continue
        for n, c in enumerate(a[1:], 2):
            if c in SSH_NOWHERE:
                return None
            if c in SSH_WITH_VALUE:
                val = a[n:]
                if not val:
                    val = argv[i] if i < len(argv) else ""
                    i += 1
                if c == "o":
                    k, _, v = val.replace("=", " ", 1).strip().partition(" ")
                    if k.lower() == "hostname" and named is None:
                        named = v.strip()
                break
    if not host:
        return None
    if host.startswith("ssh://"):
        host = host[6:].split("/", 1)[0].rpartition("@")[2]
        host = host[1:].partition("]")[0] if host.startswith("[") else host.partition(":")[0]
    else:
        host = host.rpartition("@")[2]
    host = (named if named and "%" not in named else host).lower()
    return host if host and len(host) <= 253 and host.isprintable() and " " not in host else None


def _pidfd(pid: int):
    opener = getattr(os, "pidfd_open", None)
    if opener is None:
        return -1
    try:
        return opener(pid)
    except OSError as e:
        return -1 if e.errno in (errno.ENOSYS, errno.EPERM) else None


def _alive(pidfd: int) -> bool:
    if pidfd < 0:
        return True
    import signal
    try:
        signal.pidfd_send_signal(pidfd, 0)
        return True
    except (OSError, AttributeError):
        return False
    finally:
        os.close(pidfd)


def identity(pid: int) -> dict | None:
    """loginuid, session, effective uid and start of `pid`, read with the process pinned. None if it is gone."""
    pidfd = _pidfd(pid)
    if pidfd is None:
        return None
    start = _start(pid)
    luid = _int(_read(f"/proc/{pid}/loginuid", 32))
    ses = _int(_read(f"/proc/{pid}/sessionid", 32))
    try:
        euid = os.stat(f"/proc/{pid}").st_uid
    except OSError:
        euid = None
    same = start is not None and _start(pid) == start
    if not _alive(pidfd) or not same:
        return None
    return {"loginuid": None if luid is None or luid < 0 or luid >= UNSET else luid,
            "ses": None if ses is None or ses < 0 or ses >= UNSET else ses,
            "euid": euid, "start": start, "pinned": pidfd >= 0}


def _argv(pid: int, start: int | None, exe: str | None) -> list[str] | None:
    """The command line once the exec completed: /proc/<pid>/exe names the executed file (read as a link, never
    followed: it can be a file of another mount namespace) and the process is the same one (same start). None if not
    yet, or gone."""
    try:
        now = os.readlink(f"/proc/{pid}/exe").removesuffix(" (deleted)")
    except OSError:
        return None
    if exe is not None and now != exe:
        return None
    raw = _read(f"/proc/{pid}/cmdline", ARGV_MAX)
    if start is not None and _start(pid) != start:
        return None
    if not raw:
        return None
    return [a.decode("utf-8", "replace") for a in raw.rstrip(b"\0").split(b"\0")][:64]


def note(efd: int, pid: int, cgroup: str) -> None:
    """From the exec watcher's reader, for a notification whose process is in a login session. Never raises."""
    if not ENABLED[0]:
        return
    try:
        _note(efd, pid, cgroup)
    except Exception:  # noqa: BLE001 - the exec watcher never stops for this
        _stats["dropped"] += 1
        _dropped_by[None] += 1


def _note(efd: int, pid: int, cgroup: str) -> None:
    sess = session_of(cgroup)
    if sess is None:
        return
    _stats["seen"] += 1
    try:
        exe = os.readlink(f"/proc/self/fd/{efd}").removesuffix(" (deleted)")
    except OSError:
        return

    def euid_of():
        try:
            return os.stat(f"/proc/{pid}").st_uid
        except OSError:
            return None
    if exe in BOOT_TOOLS or "/usr" + exe in BOOT_TOOLS:
        _note_boot(exe, pid)
    kind = classify(exe, euid_of)
    if kind is None:
        return
    try:
        fst = os.fstat(efd)
    except OSError:
        return
    ident = identity(pid)
    if ident is None:
        _stats["gone"] += 1
        return
    if not ident["pinned"]:
        _stats["unpinned"] += 1
    key = (fst.st_dev, fst.st_ino, fst.st_ctime_ns, ident["loginuid"], ident["ses"])
    now_m = time.monotonic()
    if kind == "file":
        with _lock:
            hit = _repeats.get(key)
            if hit is not None and now_m - hit[0] < REPEAT_S:
                hit[1] += 1
                _stats["repeats"] += 1
                return
            _repeats.pop(key, None)
            _repeats[key] = [now_m, 0]
            while len(_repeats) > REPEAT_MAX:
                _repeats.popitem(last=False)
    rec = {"kind": kind, "exe": exe, "pid": pid, "start": ident["start"], "loginuid": ident["loginuid"],
           "ses": ident["ses"], "euid": ident["euid"], "pinned": ident["pinned"], "slice_uid": sess[0],
           "session": sess[1], "dev": fst.st_dev, "ino": fst.st_ino, "size": fst.st_size,
           "ctime_ns": fst.st_ctime_ns, "mtime_ns": fst.st_mtime_ns, "t": time.time(), "boot": _boot_now(),
           "_m": now_m}
    argv = _argv(pid, ident["start"], exe)
    with _lock:
        if kind not in ("file", "ssh"):   # every tool: its exit (the result decides whether its effect is its own)
            _tool_runs[(pid, ident["start"])] = {"exit": None, "_m": now_m}
            while len(_tool_runs) > RUNS_MAX * 4:
                _tool_runs.popitem(last=False)
        if kind == "pkg":
            k = (pid, ident["start"])
            _runs.pop(k, None)
            _runs[k] = {**rec, "exit": None}
            _runs_by_pid[pid] = k
            while len(_runs) > RUNS_MAX:
                old, gone = _runs.popitem(last=False)
                if _runs_by_pid.get(gone["pid"]) == old:
                    _runs_by_pid.pop(gone["pid"], None)
        if argv is not None:
            rec["argv"] = argv
            _push(rec)
        else:
            _argv_wait.pop(pid, None)
            _argv_wait[pid] = rec
            while len(_argv_wait) > ARGV_PENDING_MAX:
                _push(_argv_wait.popitem(last=False)[1])
    _stats["kept"] += 1


def _note_boot(exe: str, pid: int) -> None:
    """A person rebuilding what boots the server: when, and who."""
    ident = identity(pid)
    if ident is None:
        return
    with _lock:
        _boot_runs[(pid, ident["start"])] = {"exe": exe, "pid": pid, "start": ident["start"], "t": time.time(),
                                             "loginuid": ident["loginuid"], "exit": None}
        while len(_boot_runs) > RUNS_MAX:
            _boot_runs.popitem(last=False)


def boot_runs(now: float | None = None) -> list[dict]:
    """The rebuilds seen from login sessions: still running (`exit` None), or ended less than RUN_KEEP_S ago."""
    now = time.time() if now is None else now
    with _lock:
        for k, r in list(_boot_runs.items()):
            if r["exit"] is None and _start(r["pid"]) != r["start"]:
                r["exit"] = now
            if r["exit"] is not None and now - r["exit"] > RUN_KEEP_S:
                del _boot_runs[k]
        return [dict(r) for r in _boot_runs.values()]


def _new_ssh(rec: dict) -> bool:
    """Where an ssh goes, once per machine and session (0.1.3, B49). With `_lock` held."""
    rec["host"] = ssh_dest(rec.get("argv") or [])
    if rec["host"] is None:
        return False
    key = ("ssh", rec["loginuid"], rec["ses"], rec["host"])
    hit = _repeats.get(key)
    if hit is not None and rec["_m"] - hit[0] < REPEAT_S:
        hit[1] += 1
        _stats["repeats"] += 1
        return False
    _repeats[key] = [rec["_m"], 0]
    while len(_repeats) > REPEAT_MAX:
        _repeats.popitem(last=False)
    return True


def _push(rec: dict) -> None:
    if rec.get("kind") == "ssh" and not _new_ssh(rec):
        return
    q = _done if rec.get("kind") in ("file", "ssh") else _done_tools   # what anyone can repeat, apart
    if len(q) == q.maxlen:
        _stats["dropped"] += 1
        _dropped_by[q[0].get("loginuid")] += 1
    q.append(rec)


def take_dropped() -> dict:
    """{loginuid: n} of what the queues dropped since the last call."""
    with _lock:
        out = dict(_dropped_by)
        _dropped_by.clear()
    return out


def observe_exec(pid: int) -> None:
    """From the netlink reader, on every exec: the command line of a candidate that was still waiting for it."""
    if pid not in _argv_wait:
        return
    with _lock:
        rec = _argv_wait.get(pid)
    if rec is None:
        return
    argv = _argv(pid, rec["start"], rec["exe"])
    if argv is None:
        return
    with _lock:
        if _argv_wait.get(pid) is rec:
            del _argv_wait[pid]
            rec["argv"] = argv
            run = _runs.get(_runs_by_pid.get(pid))
            if run is not None and run.get("start") == rec["start"]:
                run["argv"] = argv
            _push(rec)


def observe_exit(pid: int, code: int | None = None) -> None:
    """From the netlink reader, on every process exit: when a package run ended, and how each tool ended."""
    if _tool_runs:
        with _lock:   # note() adds and drops entries from another thread
            for key in [k for k in _tool_runs if k[0] == pid and _tool_runs[k]["exit"] is None][-1:]:
                _tool_runs[key]["exit"] = code if code is not None else -1
    if _boot_runs:
        with _lock:
            for key, r in _boot_runs.items():
                if key[0] == pid and r["exit"] is None:
                    r["exit"] = time.time()
    k = _runs_by_pid.get(pid)
    if k is None:
        return
    with _lock:
        run = _runs.get(k)
        if run is not None and run.get("exit") is None:
            run["exit"] = time.time()
            run["exit_boot"] = _boot_now()
        _runs_by_pid.pop(pid, None)
        rec = _argv_wait.get(pid)
        if rec is not None and rec.get("start") == k[1]:
            del _argv_wait[pid]
            _push(rec)


def tracking() -> bool:
    """Is there a tool or package run whose exit matters? (the netlink reader parses exit codes only then)"""
    if _runs_by_pid:
        return True
    with _lock:
        return any(r["exit"] is None for r in list(_tool_runs.values())[-64:])


def exit_of(pid, start) -> int | None:
    """How a tool run ended (0 is well), or None if not known (still running, or its exit was not seen)."""
    r = _tool_runs.get((pid, start))
    code = (r or {}).get("exit")
    return None if code is None or code == -1 else int(code)


def take(now_m: float | None = None) -> list[dict]:
    """What was captured since the last call (the collector of the action log, each sweep)."""
    now_m = time.monotonic() if now_m is None else now_m
    with _lock:
        for pid in [p for p, r in _argv_wait.items() if now_m - r["_m"] >= ARGV_WAIT_S]:
            _push(_argv_wait.pop(pid))
        out = sorted([*_done, *_done_tools], key=lambda r: r["_m"])
        _done.clear()
        _done_tools.clear()
    return [{k: v for k, v in r.items() if k != "_m"} for r in out]


def runs(now: float | None = None) -> list[dict]:
    """The package runs seen from login sessions (alive, or ended less than RUN_KEEP_S ago)."""
    now = time.time() if now is None else now
    with _lock:
        for k in [k for k, r in _runs.items() if r.get("exit") is not None and now - r["exit"] > RUN_KEEP_S]:
            gone = _runs.pop(k)
            if _runs_by_pid.get(gone["pid"]) == k:
                _runs_by_pid.pop(gone["pid"], None)
        return [{k: v for k, v in r.items() if k != "_m"} for r in _runs.values()]


def alive_check(now: float | None = None) -> None:
    """A run whose exit the netlink reader did not see (it was not running, or lost events): gone by now."""
    now = time.time() if now is None else now
    with _lock:
        for k, r in _runs.items():
            if r.get("exit") is None and _start(r["pid"]) != r["start"]:
                r["exit"] = now
                r["exit_unsure"] = True


def stats() -> dict:
    return dict(_stats, waiting=len(_argv_wait), runs=len(_runs))


def clear() -> None:
    with _lock:
        _done.clear()
        _done_tools.clear()
        _dropped_by.clear()
        _argv_wait.clear()
        _repeats.clear()
        _runs.clear()
        _runs_by_pid.clear()
        _tool_runs.clear()
        _boot_runs.clear()
        for k in _stats:
            _stats[k] = 0
