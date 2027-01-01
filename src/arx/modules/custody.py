"""Arx · custody: folders and files that can be worked with in the server and leave it only with two signatures (0.1.3).

What is in custody is closed by the kernel (custodybook): only a room opened by Arx, or a service declared as its
reader, can open it. A person works inside a room (custodyroom): a transient unit of systemd with their own user, no
network and a terminal whose output is counted. A file leaves with `arx custody release`: its content is fixed by its
sha256 and two other people above whoever asks sign it with their second factor.

This module is the desk of the gate (`Desk`): the record of what is in custody (in the gate's sealed state), who may
work in it, who may sign, the requests and their signatures, the rooms and what each person has seen. The gate checks
and keeps every signature; the command that asks only carries them. Without anything in custody the desk does nothing.

Every time limit runs on the gate's own observed clock (obstime.Own), never on the wall clock.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import math
import os
import re
import secrets
import socket
import stat
import struct
import sys
import threading
import time

from arx import fdwait
from arx.fswalk import clean_path
from arx.i18n import N_, tr
from arx.redact import printable

MATURE_S = 72 * 3600          # role, mark and factors unchanged for this long before an account can sign
SIGN_S = 30 * 60              # the signatures of one request
USE_S = 15 * 60               # what was signed is used, or the copy is there, for this long
OPENING_S = 60                # from asking for a room to being in it
STARTING_S = 10               # what systemd may take from the request to the unit being there
ORPHAN_S = 60                 # a room whose connection with the gate was cut
MIB = 1 << 20
HOUR_MIB, DAY_MIB = 1, 4
HOUR_MAX_MIB, DAY_MAX_MIB = 1024, 8192
LEASE = 64 << 10
COPY_MAX = 256 * MIB
KEEP_S = 1.0                  # what is shown is written down once in this time at most
ROOTS_MAX, READERS_MAX, REQS_MAX, REQS_EACH, ROOMS_MAX, ROOMS_EACH, LOG_MAX = 64, 64, 32, 8, 12, 3, 100
DEPTH_MAX, ENTRIES_MAX = 48, 1_000_000
REASON_MIN, REASON_MAX = 8, 200
SEEN_MAX = 200                # programs and files kept of each room
LINE_MAX = 64 << 10           # one line of a room
PATROL_S = 30.0
ARM_CALM_S, ARM_AGAIN_S = 30.0, 2.0   # at start: tried again this often for this long before saying it cannot be closed
RAN_MAX = 64                  # units of rooms and jobs remembered after they end
SHELL_S = 30                  # between a room presenting itself and its shell being opened
UNIT_FRESH_S = 120.0          # what a unit that was just asked for has to present itself
TRIES = 3
ROLES = ("operator", "subadmin", "admin", "superadmin")
# reading the kernel's memory, the swap or a raw disk (kshield.X_*): what custody only gives with two signatures
DEEP = 2 | 4 | 8 | 16 | 256         # BPFREAD, KCORE, SWAP, DEVMEM, DISK
# approved, then the same command again
WINDOWED = ("protect-off", "gate-off", "modules-off", "protect-unlock", "protect-modules", "uninstall", "downgrade")
DONE_BY_GATE = ("release", "remove", "reader", "unread", "budget")
CGROUPS = "/sys/fs/cgroup"
BRIEF_S = 1.0                 # what the closing waits, at most, to know which services are reading
FIRST_MAX = 128               # units already said that begin before the closing
FIRST_AGAIN_S = 30.0          # when systemd does not answer which ones they are, until it is asked again: twice as long
FIRST_SLOW_S = 3600.0         # each time, up to this
HINT = "custody.on"           # next to the gate's socket: there is something in custody (says nothing else)
# what the gate says of its record (auth_seal) when what is missing from it means nothing
_NO_RECORD = ("forged", "gone", "previous", "reinstalled", "rolled_back", "key_lost", "unavailable")
_ID = re.compile(r"^[0-9a-f]{6}$")
_UNIT = re.compile(r"^[A-Za-z0-9@_.:\\-]{1,200}\.service$")
# units that run what other people tell them to: declaring one a reader would open the files to anybody
RUN_FOR_OTHERS = re.compile(r"^(sshd?|cron|crond|cronie|anacron|atd|at|docker|containerd|podman|crio|kubelet|libvirtd|user|"
                            r"getty|serial-getty|console-getty|container-getty|rescue|emergency|sudo|polkit|dbus|"
                            r"dbus-broker|systemd-.*|arx.*)(@.*)?\.service$")


class No(Exception):
    """A request the desk does not take: a code (error_text says it) and what goes with it."""

    def __init__(self, why: str, **more):
        super().__init__(why)
        self.why, self.more = why, more


class Leaving(OSError):
    """This gate is going: what is closed is the next one's, which does what is left to do."""


# ── what is signed and asked for ─────────────────────────────────────────────
def canonical(x) -> bytes:
    return json.dumps(x, sort_keys=True, separators=(",", ":")).encode()


def action(kind: str, *parts) -> str:
    """The action a pass is given for: the kind and a short fingerprint of exactly what is asked (it always fits)."""
    return f"custody {kind} {hashlib.sha256(canonical(list(parts))).hexdigest()[:16]}"


def request_sha(r: dict) -> str:
    """What the signers sign: who asks for what, whole."""
    return hashlib.sha256(canonical({k: r.get(k) for k in ("id", "kind", "by", "detail")})).hexdigest()


def sign_action(rid: str, sha: str, yes: bool) -> str:
    return f"custody {'approve' if yes else 'deny'} {rid} {str(sha)[:12]}"


def who_list(roles, names) -> tuple[list[str], list[str]]:
    """(roles, accounts) that may work in it; with neither, every role."""
    r = [x for x in ROLES if x in (roles or [])]
    a = sorted({str(x)[:32] for x in (names or []) if isinstance(x, str) and x})[:32]
    return (r, a) if r or a else (list(ROLES), [])


# ── accounts: who works, who signs, since when ───────────────────────────────
def _h(x) -> str:
    return hashlib.sha256(canonical(x)).hexdigest()[:16]


def parts_of(photo: dict, totp) -> dict:
    """What restarts the 72 hours of an account when it changes, as fingerprints. Its list of permissions is not there:
    it decides nothing about signing."""
    keys = [[k.get("id"), k.get("blob")] if isinstance(k, dict) else k for k in photo.get("keys") or []]
    return {"role": _h(photo.get("role")), "custodian": _h(bool(photo.get("custodian"))),
            "status": _h(photo.get("status")), "password": _h(photo.get("pw")), "keys": _h(keys),
            "words": _h(photo.get("seed")), **({"authenticator": _h(totp)} if totp is not None else {})}


def turned_off(old, new) -> list[tuple[str, str]]:
    """What a new configuration turns off of what custody rests on: (key, kind of request)."""
    from arx.modules import modguard

    def on(d) -> dict:
        d = d if isinstance(d, dict) else {}
        p, g = (d.get(k) if isinstance(d.get(k), dict) else {} for k in ("protect", "gate"))
        return {"protect.enabled": p.get("enabled") is not False, "gate.mode": g.get("mode") in ("observe", "prevent"),
                "modules.guard": modguard.settings(d)["guard"] == "enforce"}
    was, now = on(old), on(new)
    return [(k, kind) for k, kind in (("protect.enabled", "protect-off"), ("gate.mode", "gate-off"),
                                      ("modules.guard", "modules-off"))
            if was[k] and not now[k]]


def signers(photos: dict, who: str | None, role: str) -> list[str]:
    """The accounts above whoever asks: for an operator or a subadmin, admins, the superadmin and custodians; for an
    admin, the superadmin and custodians; for the superadmin, custodians. Never whoever asks."""
    above = {"superadmin": (), "admin": ("superadmin",)}.get(role, ("admin", "superadmin"))
    return sorted(n for n, a in photos.items() if n != who and isinstance(a, dict) and a.get("status") == "active"
                  and (a.get("custodian") or a.get("role") in above))


def may_work(photo: dict | None, name: str, root: dict) -> bool:
    from arx import accounts
    return bool(photo) and photo.get("status") == "active" and "window" in accounts.perms_of(photo) \
        and (photo.get("role") in (root.get("roles") or ()) or name in (root.get("accounts") or ()))


def lacking(photos: dict, roles, names) -> dict | None:
    """Who could work in it and would not have two people to sign: {"role", "account", "have"}, of the highest role;
    or, if nobody who can configure Arx could get two signatures to take it back, {"remove": True}. None: all well."""
    from arx import accounts
    asked = []
    for name, a in photos.items():
        if isinstance(a, dict) and a.get("status") == "active" and (a.get("role") in roles or name in names):
            asked.append((a.get("role"), name))
    asked += [(r, None) for r in roles if not any(x == r for x, _n in asked)]
    asked.sort(key=lambda x: ROLES.index(x[0]) if x[0] in ROLES else -1, reverse=True)
    for role, name in asked:
        have = signers(photos, name, role)
        if len(have) < 2:
            return {"role": role, "account": name, "have": have}
    if not any(a.get("status") == "active" and "configure" in accounts.perms_of(a) and
               len(signers(photos, n, a.get("role"))) >= 2 for n, a in photos.items() if isinstance(a, dict)):
        return {"remove": True}
    return None


def able(photos: dict) -> list[str]:
    """The roles that already have two people above them to sign, for a folder added without saying who works in it.
    With none, every role: the refusal then says what is lacking."""
    return [r for r in ROLES if (lacking(photos, [r], []) or {}).get("role") != r] or list(ROLES)


# ── time and budget ──────────────────────────────────────────────────────────
def passed(mark, now: tuple) -> float | None:
    """Seconds observed since that mark; None if it is of another epoch (the gate's own time was lost)."""
    try:
        epoch, at = mark
        return max(0.0, float(now[1]) - float(at)) if epoch == now[0] else None
    except (TypeError, ValueError):
        return None


def lease(spent: dict, limits: dict, seen: float, want: int) -> dict:
    """What the terminal of that account may still show now, up to `want`, and it is written down as shown. With
    nothing left: in how many seconds there is more."""
    h, d = int(seen // 3600), int(seen // 86400)
    now = {"h": [h, 0], "d": [d, 0]}
    for k, mine in now.items():
        old = spent.get(k)
        if isinstance(old, list) and len(old) == 2 and old[0] == mine[0]:
            mine[1] = max(0, int(old[1]))
    hour, day = int(limits["hour"]), int(limits["day"])
    got = max(0, min(int(want), hour - now["h"][1], day - now["d"][1]))
    now["h"][1] += got
    now["d"][1] += got
    spent.update(now)
    out: dict = {"lease": got}
    if got <= 0:
        out["resume_in"] = math.ceil(((d + 1) * 86400 if now["d"][1] >= day else (h + 1) * 3600) - seen) or 1
    elif (now["h"][1] >= 0.8 * hour and spent.get("said_h") != h) or \
            (now["d"][1] >= 0.8 * day and spent.get("said_d") != d):
        out["warn"] = True
        if now["h"][1] >= 0.8 * hour:
            spent["said_h"] = h
        if now["d"][1] >= 0.8 * day:
            spent["said_d"] = d
    return out


def give_back(spent: dict, seen: float, n: int) -> None:
    for k, idx in (("h", int(seen // 3600)), ("d", int(seen // 86400))):
        old = spent.get(k)
        if isinstance(old, list) and len(old) == 2 and old[0] == idx:
            old[1] = max(0, int(old[1]) - max(0, int(n)))


def copy_max(where: str = "/run") -> int:
    """The biggest file that can be taken out now: the copy lives in memory, and leaves half of what is free there."""
    try:
        v = os.statvfs(where)
    except OSError:
        return COPY_MAX
    return min(COPY_MAX, v.f_bavail * v.f_frsize // 2)


# ── the tree before taking it ────────────────────────────────────────────────
SUBVOLUME_INO = 256                    # the top folder of a btrfs subvolume always has this number
MOUNTS = ("/proc/self/mountinfo", "/proc/1/mountinfo")     # as this process sees them, and as the server does


def mounted_below(path: str, tables: tuple = MOUNTS) -> str | None:
    """The first place below that folder where something is mounted. It includes a folder or a file of the same disk put
    there with a bind mount, which the device number does not tell apart."""
    top = path.rstrip("/") + "/"
    for table in tables:
        with contextlib.suppress(OSError), open(table, encoding="utf-8", errors="surrogateescape", newline="\n") as f:
            for ln in f:
                x = ln.split(" ")
                at = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), x[4]) if len(x) > 4 else ""
                if at.startswith(top) and at != top:
                    return at
    return None


def _same_mount(a: str, b: str) -> bool:
    """Is that folder of the same mount? A btrfs subvolume has another device number, with nothing mounted on it."""
    from arx import textio
    try:
        with contextlib.ExitStack() as done:
            ids = []
            for p in (a, b):
                fd = os.open(p, getattr(os, "O_PATH", os.O_RDONLY) | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
                done.callback(os.close, fd)
                ids.append(textio.fd_mnt_id(fd))
    except OSError:
        return False
    return ids[0] is not None and ids[0] == ids[1]


def survey(path: str, dev: int, entries: int = ENTRIES_MAX, pause: float = 0.001) -> tuple[str, str] | None:
    """Can the whole folder be taken? (code, path) of the first thing that prevents it: too deep, another file system
    mounted inside, or a file with a hard link outside. It lets go of the processor now and then."""
    links: dict[tuple, list] = {}
    left, todo = entries, [(path, 0, dev)]
    while todo:
        at, depth, dev = todo.pop()
        try:
            it = os.scandir(at)
        except FileNotFoundError:
            if at == path:
                raise
            continue                              # it was deleted meanwhile
        with it:
            for e in it:
                left -= 1
                if left < 0:
                    return "big", path
                if not left % 200 and pause:
                    time.sleep(pause)
                try:
                    st = e.stat(follow_symlinks=False)
                except FileNotFoundError:
                    continue
                is_dir = stat.S_ISDIR(st.st_mode)
                if (st.st_dev != dev or (is_dir and os.path.ismount(e.path))) and not (
                        is_dir and st.st_ino == SUBVOLUME_INO and _same_mount(at, e.path)):
                    return "mount", e.path
                if depth + 1 > DEPTH_MAX:
                    return "deep", e.path
                if is_dir:
                    todo.append((e.path, depth + 1, st.st_dev))
                elif st.st_nlink > 1:
                    seen = links.setdefault((st.st_dev, st.st_ino), [st.st_nlink, 0, e.path])
                    seen[1] += 1
    for want, got, where in links.values():
        if want > got:
            return "links", where
    return None


# ── what comes from outside this module ──────────────────────────────────────
class Bus:
    """What the desk asks systemd (the gate starts no process of its own)."""

    def start(self, unit: str, props: list) -> bool:
        from arx import sdbus
        return sdbus.start_transient(unit, props)

    def stop(self, unit: str) -> bool:
        from arx import sdbus
        return sdbus.stop_unit(unit)

    def show(self, unit: str, props: tuple) -> dict | None:
        from arx import sdbus
        return sdbus.show(unit, props)

    def version(self) -> int:
        from arx import sdbus
        m = re.match(r"v?(\d+)", str(sdbus.manager_property("Version") or ""))
        return int(m.group(1)) if m else 0

    @staticmethod
    def cgid(cgroup: str) -> int | None:
        """The number the kernel knows that cgroup by (the inode of its folder)."""
        if not cgroup.startswith("/") or ".." in cgroup.split("/"):
            return None
        from arx.modules import bpflsm
        return bpflsm.cgroup_id(cgroup)

    def main(self, unit: str) -> tuple[int, int] | None:
        """(main process, cgroup number) of that unit, if the process really is in it."""
        got = self.show(unit, ("MainPID", "ControlGroup")) or {}
        cg = str(got.get("ControlGroup") or "")
        try:
            pid = int(got.get("MainPID") or 0)
            with open(f"/proc/{pid}/cgroup", encoding="utf-8", errors="surrogateescape", newline="\n") as f:
                if f"0::{cg}" not in f.read().split("\n"):
                    return None
        except (OSError, ValueError):
            return None
        num = self.cgid(cg)
        return (pid, num) if pid > 0 and num else None

    def shell(self, unit: str) -> int | None:
        """The number of the cgroup where the shell of a room runs, below the one of its unit."""
        from arx.modules import custodyroom
        cg = str((self.show(unit, ("ControlGroup",)) or {}).get("ControlGroup") or "")
        return self.cgid(f"{cg}/{custodyroom.SUB}") if cg else None

    def print_of(self, unit: str) -> str | None:
        """The fingerprint of how the service is defined: the content of its unit file and its drop-ins."""
        got = self.show(unit, ("LoadState", "FragmentPath", "DropInPaths"))
        if not got or got.get("LoadState") != "loaded" or not got.get("FragmentPath"):
            return None
        from arx.modules import custodyready
        h = hashlib.sha256()
        for p in [got["FragmentPath"], *str(got.get("DropInPaths") or "").split()]:
            try:
                with open(p, "rb") as f:
                    raw = f.read(1 << 20)
            except OSError:
                return None
            if custodyready.is_own(p, raw):       # the one Arx puts there: it is not part of what was signed
                continue
            h.update(os.fsencode(p) + b"\0%d\0" % len(raw) + raw)
        return h.hexdigest()


def _slice_path(name: str) -> str:
    """The cgroup of a slice: `a-b.slice` is inside `a.slice`."""
    base = name.removesuffix(".slice")
    if not name.endswith(".slice") or not base.strip("-") or "/" in name:
        return ""
    parts = base.split("-")
    return "".join(f"/{'-'.join(parts[:i])}.slice" for i in range(1, len(parts) + 1))


def _real_book(keeper):
    """The one the gate opened when it started: one per gate, and its descriptors are in the gate's own list."""
    return getattr(keeper, "custody", None)


def _refused(path: str) -> str | None:
    try:
        from arx.modules import custodybook
    except ImportError:
        return None
    return custodybook.refused(path)


def _held(path: str) -> str:
    """The image file (or network disk) the file system of that path is in. "": a disk or a volume."""
    from arx.modules import rawdisk
    disks = rawdisk.Disks()
    return disks.held(disks.under(path))


def _root_of(r: dict):
    try:
        from arx.modules.custodybook import Root
    except ImportError:
        from collections import namedtuple
        Root = namedtuple("Root", "id dev ino path is_dir fs")
    return Root(int(r["id"]), int(r["dev"]), int(r["ino"]), r["path"], bool(r.get("dir", True)), str(r.get("fs") or ""))


def from_disk(d, good: bool) -> dict | None:
    """The record as the state on disk has it. What closes files counts even if the state could not be checked;
    signatures, requests, readers, what each account was and the budget, only from a state that is known to be ours."""
    if not isinstance(d, dict):
        return None
    if good:
        return d
    roots = [r for r in d.get("roots") or [] if isinstance(r, dict) and clean_path(r.get("path"))
             and all(type(r.get(k)) is int for k in ("id", "dev", "ino")) and not r.get("new")]
    return {"roots": roots[:ROOTS_MAX], "n": d["n"] if type(d.get("n")) is int else 0} if roots else None


class _Link:
    """The connection of one room or one job with the gate."""

    def __init__(self, sock, what: str, rid: str, pid: int, cg: int):
        self.sock, self.what, self.id, self.pid, self.cg = sock, what, rid, pid, cg
        self.buf = bytearray()
        self.open = self.over = False

    def fileno(self) -> int:
        return self.sock.fileno()

    def say(self, d: dict) -> bool:
        try:
            self.sock.sendall((json.dumps(d) + "\n").encode())
            return True
        except OSError:
            return False

    def lines(self) -> list[dict] | None:
        """What arrived, already whole; None: the other end is gone (or says nonsense)."""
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

    def close(self) -> None:
        with contextlib.suppress(OSError):
            self.sock.close()


class _Watch:
    """Tells at once when systemd creates the cgroup of a reader (inotify on the folder it is created in), so that a
    service that restarts can read from its start. Without inotify the round does it."""

    def __init__(self, open_dir=None):
        self.fd, self.libc, self.dirs = -1, None, {}
        self.open_dir = open_dir or (lambda d: os.open(d, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC))
        try:
            import ctypes
            self.libc = ctypes.CDLL(None, use_errno=True)
            self.fd = self.libc.inotify_init1(0o4000 | 0o2000000)
        except (OSError, AttributeError):
            self.fd = -1

    def keep(self, dirs: set) -> None:
        if self.fd < 0:
            return
        for d in set(self.dirs) - dirs:
            self.libc.inotify_rm_watch(self.fd, self.dirs.pop(d))
        for d in dirs - set(self.dirs):
            try:
                at = self.open_dir(d)
            except OSError:
                continue
            try:                                                            # IN_CREATE | IN_ONLYDIR
                wd = self.libc.inotify_add_watch(self.fd, b"/proc/self/fd/%d" % at, 0x100 | 0x1000000)
            finally:
                os.close(at)
            if wd >= 0:
                self.dirs[d] = wd

    def drain(self) -> None:
        """What arrived is read whole. A folder that was deleted is no longer watched: the next `keep` watches the one
        that takes its place."""
        with contextlib.suppress(OSError):
            while raw := os.read(self.fd, 65536):
                i = 0
                while i + 16 <= len(raw):
                    wd, mask, _cookie, n = struct.unpack_from("iIII", raw, i)
                    i += 16 + n
                    if mask & 0x8000:                                        # IN_IGNORED
                        self.dirs = {d: w for d, w in self.dirs.items() if w != wd}

    def close(self) -> None:
        if self.fd >= 0:
            with contextlib.suppress(OSError):
                os.close(self.fd)
            self.fd = -1


class Desk:
    """The custody of one gate. Its record lives in the gate's sealed state (`keeper.auth["custody"]`) and is only
    touched with the gate's state lock taken; systemd is never asked with that lock taken."""

    def __init__(self, keeper, make_book=None, bus=None):
        self.k = keeper
        self._make = make_book or _real_book
        self.bus = bus or Bus()
        self.lock = getattr(keeper, "state_lock", None) or threading.RLock()
        self.work = threading.Lock()         # one change of what is in custody at a time
        self._going = threading.Lock()       # once this gate leaves, it does not touch what the kernel keeps closed
        self._book = None
        self.armed = False
        self.why: str | None = None          # why what is in custody is not closed by this gate yet
        self.links: dict[str, _Link] = {}
        self.cgs: dict[str, tuple[int, str]] = {}     # reader unit → (cgroup number, cgroup)
        self._slices: dict[str, str] = {}             # reader unit → the slice systemd starts it in
        self._cg_lock = threading.RLock()             # one look at the readers at a time; taken before `lock`, never after
        self.jobs: dict[int, int] = {}       # cgroup of a job that reads → root
        self.cut: dict[str, float] = {}      # room → when its connection was cut (steady clock)
        self.absent: dict[int, str] = {}
        self.noted: dict[int, str] = {}      # root → what to know of one that is closed
        self._left_out: set[str] = set()     # accepted to read the kernel or a raw disk, and left out (_keep_deep)
        self.moved: dict[int, str] = {}      # root → where it is closed now, if that is not its path
        self.own = 0                         # refusals of Arx's own guardian: it does not read them either
        self._thread: threading.Thread | None = None
        self._pipe: tuple[int, int] | None = None
        self._ticks = 0
        self._looked = None
        self._next_arm = 0.0
        self._calm_until = float("-inf")     # starting: what cannot be closed yet is not said until then
        self._unsaid = False
        self._said: dict = {}
        self.ahead: dict[str, tuple[float, int]] = {}   # account → (gate's time, bytes written down as shown and not yet)
        self._asks: list = []                # rooms waiting for the next time it can be written down
        self._kept_at = float("-inf")
        self._listed = None                           # what the list for the next start says (custodyboot), once written
        self._recalled = False                        # the names of the disks in that list, already told to the book
        self._first = None                            # the thread that looks at what ran before the closing, once per gate
        self._first_due, self._first_wait = 0.0, FIRST_AGAIN_S   # systemd did not answer it: when to ask again
        self._first_said = False

    # ── the record ───────────────────────────────────────────────────────────
    def st(self, make: bool = False) -> dict:
        auth = getattr(self.k, "auth", None)
        got = auth.get("custody") if isinstance(auth, dict) else None
        if isinstance(got, dict):
            return got
        if make and isinstance(auth, dict):
            return auth.setdefault("custody", {})
        return {}

    def roots(self) -> list[dict]:
        return [r for r in self.st().get("roots") or [] if isinstance(r, dict)]

    def active(self) -> bool:
        return bool(self.st().get("roots"))

    def trusted(self) -> bool:
        """Is the record the one this gate sealed? Until it is known, nothing is signed, opened or taken back."""
        return getattr(self.k, "_auth_recheck", None) is None and getattr(self.k, "auth_seal", None) != "unavailable"

    def _save(self) -> None:
        save = getattr(self.k, "_persist_auth", None)
        if save is not None:
            save()

    def _now(self) -> tuple:
        return self.k._seen_now()

    def _photos(self) -> dict:
        got = (getattr(self.k, "accts", None) or {}).get("accounts")
        return dict(got) if isinstance(got, dict) else {}       # a copy: it is walked without the lock too

    def limits(self) -> dict:
        got = self.st().get("limits")
        got = got if isinstance(got, dict) else {}
        return {"hour": int(got.get("hour") or HOUR_MIB * MIB), "day": int(got.get("day") or DAY_MIB * MIB)}

    def _note(self, what: str, **extra) -> None:
        """A line of the custody's own list (what `arx custody log` shows) and an event of the gate (its alerts, and the
        chained record)."""
        with self.lock:
            log = self.st(True).setdefault("log", [])
            log.append({"at": int(time.time()), "what": what, **extra})
            del log[:-LOG_MAX]
        self.k._event("custody_" + what, **extra)

    def _root(self, rid) -> dict | None:
        return next((r for r in self.roots() if r.get("id") == rid), None)

    def _in(self, path: str) -> dict | None:
        return next((r for r in self.roots() if path == r["path"] or
                     (r.get("dir", True) and path.startswith(r["path"].rstrip("/") + "/"))), None)

    def _strayed(self, path: str) -> dict | None:
        """What is in custody and is at that path now, or holds it, because its folder was moved there."""
        return next((r for r in self.roots() if (at := self.moved.get(r["id"])) and
                     (path == at or (r.get("dir", True) and path.startswith(at.rstrip("/") + "/")))), None)

    def _nobody(self, path: str) -> No:
        """Why that path is not something in custody that can be worked with, released or taken out."""
        if (r := self._strayed(path)) is not None:
            return No("strayed", path=r["path"], detail=self.moved[r["id"]])
        return No("not_in")

    # ── the kernel's part ────────────────────────────────────────────────────
    def book(self):
        if self._book is None:
            self._book = self._make(self.k)
        return self._book

    def _ready(self) -> str | None:
        """Why this server cannot keep anything in custody now; None if it can."""
        if self.bus.version() < 248:
            return tr("custody needs systemd 248 or later")
        book = self.book()
        if book is None:
            return tr("this Arx does not have the kernel part of custody")
        return book.ready() or self._loose()

    def _loose(self) -> str | None:
        """What is open now that with something in custody takes two signatures."""
        from arx.modules import modguard
        now = time.time()
        if any(float(getattr(self.k, k, 0) or 0) > now for k in ("unlocked_until", "mod_unlocked_until")):
            return tr("there is a change window open: close it first (arx protect lock, arx protect modules lock)")
        if modguard.settings(getattr(self.k, "cfg", None))["guard"] != "enforce":
            return tr("the module guard is not in force: arx protect modules guard enforce")
        return None

    def places(self) -> list[str]:
        """The folders whose disk is not read raw either (coreguard.disks)."""
        out = []
        for p in self._own_paths():
            with contextlib.suppress(OSError):
                out.append(p if stat.S_ISDIR(os.lstat(p).st_mode) else os.path.dirname(p))
        return out

    def learned(self, given: dict, window: bool) -> dict:
        """What was learned or accepted to read (path: bits of kshield), as it holds now. With something in custody, reading
        the kernel's memory or a raw disk takes two signatures: what there was when the first folder went in holds, and
        what is accepted while a change window is open. The rest is left out. It takes no lock."""
        had = self.st().get("deep") if self.active() else None
        if window or not isinstance(had, dict):
            return given
        return {p: v & ~DEEP | v & int(had.get(p, 0)) for p, v in given.items()}

    def _keep_deep(self) -> None:
        """Keeps what holds for `learned`, and says once what it leaves out."""
        given, window = getattr(self.k, "shield_learned", None), float(getattr(self.k, "unlocked_until", 0) or 0) > time.time()
        if not self.active():
            if "deep" in self.st():
                with self.lock:
                    self.st().pop("deep", None)
                self._save()
                if self._left_out and (again := getattr(self.k, "_shield_refresh", None)) is not None:
                    again()                      # nothing in custody any more: it holds again
            self._left_out.clear()
            return
        if not isinstance(given, dict):
            return                               # the guardian has not said it yet
        asked = {p: v & DEEP for p, v in given.items() if v & DEEP}
        had = self.st().get("deep")
        if window or not isinstance(had, dict):
            if had != asked:
                with self.lock:
                    self.st()["deep"] = asked
                self._save()
            self._left_out.clear()
            return
        late = {p for p, v in asked.items() if v & ~int(had.get(p, 0))}
        self._left_out &= late
        for p in sorted(late - self._left_out)[:20]:
            self._left_out.add(p)
            self._note("left_out", program=p[:300])

    def _apply(self, without: int | None = None) -> None:
        """What the kernel keeps closed becomes what the record says, but for `without`."""
        book = self.book()
        if book is None:
            raise OSError(tr("this Arx does not have the kernel part of custody"))
        roots = [_root_of(r) for r in self.roots() if r["id"] != without]
        with self._going:
            if self._left:
                raise Leaving(tr("Arx's gate is restarting; repeat it in a moment"))
            if roots:
                book.set_roots(roots)
            else:
                book.release()
                self._book = None
        if roots:
            for rid, fs in self._told("disks").items():         # which disk it is, for the next start
                if r := self._root(rid):
                    r["fs"] = fs
        self.armed = bool(roots)
        self.why = None
        self._hint()
        self._boot_list()

    # ── the next start of the server ─────────────────────────────────────────
    def _stands(self) -> bool:
        """Does the configuration want custody to be in force? What it does not say counts as in force."""
        cfg = getattr(self.k, "cfg", None)
        protect, gate = ((cfg.get(k) if isinstance(cfg, dict) else None) or {} for k in ("protect", "gate"))
        return protect.get("enabled") is not False and gate.get("mode", "observe") in ("observe", "prevent")

    def _known_record(self) -> bool:
        """Can what the record does NOT have be trusted too? Then what is closed without being in it has no owner."""
        return self.trusted() and getattr(self.k, "auth_seal", None) not in _NO_RECORD

    def _boot_list(self) -> None:
        """What arx-early-custody.service closes at the next start is what is in custody now. While it cannot be closed for
        a moment, the list stays."""
        from arx.modules import custodyboot
        try:
            if not self.active() or not self._stands():
                if self._listed != () and self._known_record():
                    custodyboot.forget()
                    self._listed = ()
                return
            if not self.armed or self._book is None:
                return
            named = getattr(self._book, "named", tuple)()
            now = [_root_of(r) for r in self.roots() if not r.get("new")], named
            if not now[0] or self._listed == now and (at := custodyboot.list_path()) is not None and at.exists():
                return
            custodyboot.save(*now)
            self._listed = now
        except OSError as e:
            from arx.modules import vitals
            vitals.swallowed("custody.boot", e)

    def _boot_names(self) -> None:
        """To the book, which disk is which, as the last list had it: a disk that is not here yet is closed when it comes."""
        from arx.modules import custodyboot
        if self._recalled or (tell := getattr(self._book, "recall", None)) is None:
            return
        self._recalled = True
        try:
            ids = {r["id"] for r in self.roots()}
            tell([k for k in custodyboot.load()[1] if not k[3] or k[3] in ids])
        except FileNotFoundError:
            pass
        except (OSError, ValueError) as e:
            from arx.modules import vitals
            vitals.swallowed("custody.boot", e)

    def _boot_left(self) -> None:
        """What the start of the server closed and is not in custody any more (a list from before a power cut, or the
        protection turned off since) is let go: nobody else would."""
        from arx.modules import bpflsm
        if self.active() and self._stands() or not self._known_record() or bpflsm.early_custody() is None:
            return
        try:
            if self.active():
                from arx.modules import custodybook
                custodybook.let_early_go()
            elif (book := self.book()) is not None:
                book.release()
                self._book = None
        except OSError as e:
            from arx.modules import vitals
            vitals.swallowed("custody.boot", e)

    def _look_first(self) -> None:
        """What began at this start before the closing, said once with its name (custodyboot.ran_before)."""
        def look():
            from arx.modules import custodyboot, vitals
            try:
                got = custodyboot.ran_before()
                if got is None:                       # systemd did not answer: a later turn asks again
                    self._ask_later()
                    return
                foreign, unsure = got
                with self.lock:
                    st = self.st()
                    told = [u for u in st.get("first") or [] if isinstance(u, str)]
                    readers = {r["unit"] for r in st.get("readers") or []}
                    new = [u for u in foreign if u not in told and u not in readers]
                    new = new if self.active() else []
                    if new:
                        st["first"] = (told + new)[-FIRST_MAX:]
                        self._save()
                if new:
                    self._note("first", units=new[:24])
                if unsure:                            # what could not be checked now is not taken as good nor as foreign
                    self._ask_later()
            except Exception as e:  # noqa: BLE001 - what is closed does not depend on this
                vitals.swallowed("custody.first", e)
        self._first = threading.Thread(target=look, name="arx-custody-first", daemon=True)
        try:
            self._first.start()
        except RuntimeError:                          # no tasks left now: the next turn tries again
            self._first = None

    def _ask_later(self) -> None:
        """What began before the closing is not known, or not whose it is: it is asked less and less often, and that is said once."""
        wait = self._first_wait
        self._first_due, self._first_wait = time.monotonic() + wait, min(FIRST_SLOW_S, wait * 2)
        if wait >= FIRST_SLOW_S and not self._first_said:
            self._first_said = True
            with contextlib.suppress(OSError):        # nobody reads it: it is asked again all the same
                print(tr("▸ custody: it could not be found out which units began before what is in custody was closed "
                         "at this start; it is asked again every hour"), file=sys.stderr, flush=True)
        self._first = None                            # the last thing: from here on another turn can start

    def _away(self) -> dict:
        """What the kernel is not keeping closed now, with the reason."""
        return dict(self._book.absent()) if self._book is not None else {}

    def _told(self, what: str) -> dict:
        """`moved` or `notes` of the kernel part, for what is in custody."""
        tell = getattr(self._book, what, None)
        return dict(tell()) if tell is not None else {}

    def _own_paths(self) -> list[str]:
        """Where what is in custody is: its path, and also where it was moved to."""
        return [r["path"] for r in self.roots()] + sorted(set(self.moved.values()))

    def _out(self, root: dict) -> str | None:
        """Why nobody can work with it at its path now; None if they can."""
        if not self.armed:
            return self.why or "?"
        if (why := self._away().get(root["id"])) is not None:
            return why
        at = self._told("moved").get(root["id"])
        return tr("it is at {path} now; put it back in its place", path=at) if at else None

    def _hint(self) -> None:
        from arx.modules import selfprotect
        p = os.path.join(os.path.dirname(selfprotect.SOCK), HINT)
        _known.update(here=_here(), own=self._own_paths())
        with contextlib.suppress(OSError):
            if self.active():
                fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
                try:
                    os.utime(fd)                  # its date tells the other processes of Arx to ask again
                finally:
                    os.close(fd)
            else:
                os.unlink(p)

    def mine(self) -> None:
        """This process is the gate: what is in custody is asked to its own record, not to its socket."""
        with self.lock:
            _known.update(here=_here(), own=[r["path"] for r in self.roots()])

    def start(self) -> None:
        """When the gate starts, before it says it is ready: what is in custody is closed again. A folder whose `add`
        did not finish is not in custody."""
        with self.lock:
            st = self.st()
            self.mine()
            if not st.get("roots"):
                self._boot_left()
                self._boot_list()
                return
            left = [r for r in self.roots() if not r.get("new")]
            unfinished = len(left) != len(st["roots"])
            if unfinished and self.trusted():
                st["roots"] = left
                self._save()
        self._hint()                              # also if it cannot be closed now: the rest of Arx leaves it alone
        self._boot_left()
        self._calm_until = time.monotonic() + ARM_CALM_S      # the gate takes its own set just after this
        self._arm()
        self._run()

    def _arm(self) -> bool:
        self._next_arm = time.monotonic() + PATROL_S
        try:
            why = None
            if self.active():
                book = self.book()
                why = tr("this Arx does not have the kernel part of custody") if book is None else book.ready()
            if why is None:
                if self.active() and not self.armed:
                    # what a service that is running now reads is known before the closing, and enters with it
                    with contextlib.suppress(OSError, ValueError):
                        self._refresh_readers(brief=True)
                        self._readers(loading=True)
                if self.active():
                    self._boot_names()
                self._apply()
                self._readers()
        except Leaving:
            return False
        except (OSError, ValueError) as e:
            why = getattr(e, "why", None) or str(e)
        if why is not None:
            self.armed = False
            again, self.why = why == self.why, why
            if time.monotonic() < self._calm_until:
                self._unsaid, self._next_arm = True, time.monotonic() + ARM_AGAIN_S
            elif self._unsaid or not again:
                self._unsaid = False
                self._note("unarmed", why=str(why)[:300])
            return False
        self._unsaid, self._calm_until = False, float("-inf")
        return True

    def _readers(self, loading: bool = False) -> None:
        """The cgroups that can read, whole: the declared services that run now, and the jobs of Arx. If they change
        while they are being told, they are told again: what stays is always the last."""
        if not self.armed and not loading:
            return
        out = self._reading()
        while True:
            self.book().set_readers(out)
            told, out = out, self._reading()
            if out == told:
                return

    def _reading(self) -> dict[int, set]:
        with self.lock:
            out: dict[int, set] = {}
            for r in self.st().get("readers") or []:
                cg = self.cgs.get(r["unit"])
                if cg and not r.get("changed"):
                    out.setdefault(cg[0], set()).add(r["root"])
            for cg, root in self.jobs.items():
                out.setdefault(cg, set()).add(root)
            return out

    # ── what changed in the accounts ─────────────────────────────────────────
    def look(self) -> list[tuple[str, list[str]]]:
        """Compares each account with how it was. It covers every way of changing one (a command, the console, a
        recovery, a file put in place while the gate was stopped), because it looks at the result."""
        photos = self._photos()
        if not photos or not self.trusted():      # without the record there is nothing to compare with
            return []
        out = []
        with self.lock:
            now, acc = list(self._now()), self.st(True).setdefault("acc", {})
            totp = (self.k.accts.get("secrets") or {})
            again = (self.k.auth.get("rehash") or {})
            for name, photo in photos.items():
                if not isinstance(photo, dict):
                    continue
                parts, old = parts_of(photo, totp.get(name)), acc.get(name)
                if not isinstance(old, dict) or not isinstance(old.get("p"), dict):
                    acc[name] = {"p": parts, "at": now, "what": ["new"]}
                    out.append((name, ["new"]))
                    continue
                diff = [k for k in parts if parts[k] != old["p"].get(k)]
                if "password" in diff and photo.get("pw") and again.get(name) == photo["pw"]:
                    diff.remove("password")          # the same password, kept with a stronger cost
                    old["p"]["password"] = parts["password"]
                if passed(old.get("at"), now) is None:
                    old["at"] = now                  # the gate's own time was lost: counted from here
                    old["what"] = ["clock"]
                    out.append((name, ["clock"]))
                if diff:
                    old["p"].update(parts)
                    old["at"], old["what"] = now, diff
                    out.append((name, diff))
            for name in [n for n in acc if n not in photos]:
                del acc[name]
                out.append((name, ["removed"]))
            if out:
                self._save()
        if self.active():
            for name, what in out:
                self._note("signer", account=name, change=what[:8])
        return out

    def wait_of(self, name: str) -> float:
        """Seconds left before that account can sign (0: now)."""
        e = (self.st().get("acc") or {}).get(name)
        gone = passed(e.get("at"), self._now()) if isinstance(e, dict) else None
        return MATURE_S if gone is None else max(0.0, MATURE_S - gone)

    def waiting(self) -> bool:
        """Is some account counting its time before it can sign? The gate's clock is worth keeping then."""
        return self.active() and self.trusted() and any(self.wait_of(n) > 0 for n in self._photos())

    # ── requests ─────────────────────────────────────────────────────────────
    def _reqs(self) -> list[dict]:
        return self.st(True).setdefault("reqs", [])

    def _req(self, rid) -> dict | None:
        return next((r for r in self.st().get("reqs") or [] if r.get("id") == rid), None)

    def _live(self, r: dict) -> bool:
        gone = passed(r.get("at"), self._now())
        if gone is None:
            return False
        return (r.get("state") in ("hashing", "waiting") and gone < SIGN_S) or \
               (r.get("state") in ("approved", "copying") and gone < USE_S)

    def _expire(self) -> None:
        """Requests out of time, and those of an account that is no longer there."""
        said, keep = [], []
        with self.lock:
            photos = self._photos()
            for r in list(self.st().get("reqs") or []):
                if r.get("state") in ("hashing", "waiting", "approved", "copying"):
                    a = photos.get(r.get("by"))
                    if not self._live(r) or (photos and (not a or a.get("status") != "active")):
                        r["state"], r["at"] = "expired", list(self._now())
                        said.append(r)
                    keep.append(r)
                elif (passed(r.get("at"), self._now()) or 0) < 3600 and passed(r.get("at"), self._now()) is not None:
                    keep.append(r)
            if len(keep) != len(self.st().get("reqs") or []) or said:
                self.st()["reqs"] = keep
                self._save()
        for r in said:
            self._note("expired", **self._brief(r))

    def _brief(self, r: dict) -> dict:
        d = r.get("detail") or {}
        return {"id": r["id"], "kind": r["kind"], "account": r["by"],
                **{k: d[k] for k in ("path", "unit", "to", "hour", "day", "size", "sha256", "reason") if k in d}}

    def _new_request(self, kind: str, name: str, ident, detail: dict, state: str = "waiting") -> dict:
        with self.lock:
            live = [r for r in self._reqs() if self._live(r)]
            if len(live) >= REQS_MAX or sum(1 for r in live if r["by"] == name) >= REQS_EACH:
                raise No("full")
            r = {"id": secrets.token_hex(3), "kind": kind, "by": name, "auid": ident[0], "ses": ident[1],
                 "at": list(self._now()), "wall": int(time.time()), "state": state, "detail": detail, "signs": []}
            r["sha"] = request_sha(r)
            self._reqs().append(r)
            self._save()
        if state == "waiting":
            self._note("request", **self._brief(r))
        return r

    def _view(self, r: dict) -> dict:
        gone = passed(r.get("at"), self._now()) or 0
        role = (self._photos().get(r["by"]) or {}).get("role") or "operator"
        return {**{k: r.get(k) for k in ("id", "kind", "by", "wall", "state", "detail", "sha", "why", "out")},
                "signs": [s["by"] for s in r.get("signs") or []],
                "left": max(0, int((USE_S if r.get("state") in ("approved", "copying", "done") else SIGN_S) - gone)),
                "signers": [{"name": n, "wait": int(self.wait_of(n))} for n in signers(self._photos(), r["by"], role)]}

    # ── what an order that retires the protection needs (decision 7) ─────────
    def need(self, kind: str, account: str | None, pid, detail: dict | None = None) -> dict | None:
        """None if that can go on: nothing in custody, or signed by two people. If not, the answer for whoever asked,
        with the request that has to be signed (a new one, or the one already waiting)."""
        if not self.active():
            return None
        no = {"ok": False, "why": "custody"}
        if not self.trusted():
            return {**no, "detail": "unverified"}
        if not account:
            return {**no, "detail": "account"}
        detail = detail or {}
        self._expire()
        with self.lock:
            mine = [r for r in self._reqs() if r["kind"] == kind and r["by"] == account and r["detail"] == detail
                    and self._live(r)]
            if any(r["state"] == "approved" for r in mine):
                return None
            if mine:
                return {**no, "id": mine[-1]["id"], "signs": len(mine[-1]["signs"])}
        ident = self._ident(pid)
        if not ident:
            return {**no, "detail": "session"}
        try:
            return {**no, "id": self._new_request(kind, account, ident, detail)["id"], "signs": 0}
        except No as e:
            return {**no, "detail": e.why}

    def spend(self, kind: str, account: str | None, detail: dict | None = None) -> None:
        """What was signed is used: it does not serve twice."""
        done = None
        with self.lock:
            for r in self.st().get("reqs") or []:
                if r["kind"] == kind and r["by"] == account and r["detail"] == (detail or {}) \
                        and r["state"] == "approved" and self._live(r):
                    r["state"], r["at"], done = "done", list(self._now()), r
                    break
            if done is not None:
                if kind in ("uninstall", "downgrade"):
                    self.st()["leaving"] = list(self._now())
                self._save()
        if done is not None:
            self._note("done", **self._brief(done))

    def leave(self, removing: bool) -> None:
        """The gate goes. What is in custody stays closed for the next one, unless Arx is being removed (or taken to an
        older version) with the two signatures."""
        self.stop()
        if self._left:
            return
        with self._going:
            self._left = True
        with self.lock:
            if self.ahead:
                self._settle()
                self._save()
        if self._book is None and not (removing and self.active()):
            return
        gone = passed(self.st().get("leaving"), self._now()) if self.st().get("leaving") else None
        book = self.book()
        if book is None:
            return
        if removing and gone is not None and gone < USE_S:
            for r in self.st().get("rooms") or []:
                self.bus.stop(r["unit"])
            book.release()
            from arx.modules import custodyboot
            with contextlib.suppress(OSError):
                custodyboot.forget()
        else:
            book.handover()

    # ── the answers ──────────────────────────────────────────────────────────
    def answer(self, op: str, req: dict, pid) -> dict:
        fn = {"custody_list": self._list, "custody_add": self._add, "custody_remove": self._remove,
              "custody_reader": self._reader, "custody_budget": self._budget, "custody_open": self._open,
              "custody_ask": self._ask, "custody_req": self._show, "custody_sign": self._sign,
              "custody_join": self._join, "custody_ready": self._unit_ready}.get(op)
        if fn is None:
            return {"ok": False, "why": "op"}
        try:
            return {"ok": True, **fn(req, pid)}
        except No as e:
            return {"ok": False, "why": e.why, **e.more}
        except (OSError, ValueError) as e:
            return {"ok": False, "why": "kernel", "detail": str(getattr(e, "why", None) or e)[:400]}

    def _ident(self, pid):
        from arx.modules import selfprotect
        of = getattr(self.k, "_peer_pidfd_of", None)
        return selfprotect._session_of(pid, of(pid) if of is not None else None)

    def _pass(self, req: dict, pid, perm: str, act: str) -> tuple[str, dict, tuple]:
        """(account, its photo, its Linux session) of a full pass given for exactly that action."""
        from arx import accounts
        with self.lock:
            g = self.k._grant(req.get("grant"), pid)
        if not g or not g.get("full") or g.get("perm") != perm or g.get("op") != accounts._slug(act):
            raise No("grant")
        photo = self._photos().get(g["account"])
        if not photo or photo.get("status") != "active":
            raise No("grant")
        ident = self._ident(pid)
        if not ident:
            raise No("session")
        if not self.trusted():
            raise No("unverified")
        return g["account"], photo, ident

    def _list(self, req: dict, pid) -> dict:
        self._expire()
        orphaned = self._orphaned()
        with self.lock:
            st, photos = self.st(), self._photos()
            book, seen = self._book, self._now()[1]
            since = book.since() if book is not None and self.armed and hasattr(book, "since") else None
            roots = [{**{k: r.get(k) for k in ("id", "path", "dir", "by", "wall", "roles", "accounts", "new")},
                      "absent": self.absent.get(r["id"]), "moved": self.moved.get(r["id"]),
                      "note": self.noted.get(r["id"]),
                      "lacking": lacking(photos, r.get("roles") or [], r.get("accounts") or []) if photos else None}
                     for r in self.roots()]
            lim = self.limits()
            spent = {n: [s["h"][1] if s.get("h", [None])[0] == int(seen // 3600) else 0,
                         s["d"][1] if s.get("d", [None])[0] == int(seen // 86400) else 0]
                     for n, s in ((n, self._shown(n)) for n in st.get("spent") or {})}
            return {"roots": roots, "armed": self.armed if roots else None, "why_not": self.why, "since": since,
                    "orphaned": orphaned,
                    "trusted": self.trusted(), "limits": lim, "spent": spent, "own": self.own,
                    "readers": [{**{k: r.get(k) for k in ("unit", "root", "by", "wall", "changed")},
                                 "running": r["unit"] in self.cgs} for r in st.get("readers") or []],
                    "reqs": [self._view(r) for r in st.get("reqs") or []],
                    "rooms": [{k: r.get(k) for k in ("id", "root", "account", "wall", "state", "seen", "programs",
                                                     "files")} for r in st.get("rooms") or []],
                    "ran": [dict(x) for x in st.get("ran") or [] if isinstance(x, dict)],
                    "signers": [{"name": n, "role": a.get("role"), "custodian": bool(a.get("custodian")),
                                 "wait": int(self.wait_of(n))} for n, a in photos.items()
                                if isinstance(a, dict) and a.get("status") == "active" and
                                (a.get("custodian") or a.get("role") in ("admin", "superadmin"))] if roots else [],
                    "log": list(st.get("log") or [])[-LOG_MAX:] if req.get("log") else []}

    def _orphaned(self) -> list[str]:
        """The kernel sets of a gate that no longer runs and that still refuse: only a restart of the server clears them."""
        with contextlib.suppress(OSError, ValueError):
            book = self._book if self._book is not None else self._make(self.k)
            tell = getattr(book, "orphaned", None)
            return [str(p) for p in (tell() if tell is not None else None) or []]
        return []

    def _show(self, req: dict, pid) -> dict:
        self._expire()
        with self.lock:
            r = self._req(req.get("id"))
            if r is None:
                raise No("none")
            return {"req": self._view(r)}

    # ── taking a folder into custody ─────────────────────────────────────────
    def _add(self, req: dict, pid) -> dict:
        path = clean_path(req.get("path"))
        roles, names = who_list(req.get("roles"), req.get("accounts"))
        if path is None:
            raise No("path")
        name, _photo, _ident = self._pass(req, pid, "configure", action("add", path, roles, names))
        if (why := self._ready()) is not None:
            raise No("ready", detail=why)
        if os.path.realpath(path) != path:
            raise No("link", path=os.path.realpath(path))
        try:
            st = os.lstat(path)
        except OSError:
            raise No("path") from None
        if not (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode)):
            raise No("path")
        is_dir = stat.S_ISDIR(st.st_mode)
        if (why := _refused(path)) is not None:
            raise No("place", detail=why)
        if held := _held(path):
            raise No("image", path=path, held=held)
        if not is_dir and st.st_nlink > 1:
            raise No("links", path=path)
        unknown = [n for n in names if n not in self._photos()]
        if unknown:
            raise No("who", account=unknown[0])
        if (lack := lacking(self._photos(), roles, names)) is not None:
            raise No("signers", lacking=lack)
        self.look()
        if not self.work.acquire(blocking=False):
            raise No("busy")
        try:
            with self.lock:
                if len(self.roots()) >= ROOTS_MAX:
                    raise No("full")
                for r in self.roots():
                    a, b = r["path"].rstrip("/") + "/", path.rstrip("/") + "/"
                    if a.startswith(b) or b.startswith(a):
                        raise No("already", path=r["path"])
                for at in list(self.moved.values()):
                    a, b = at.rstrip("/") + "/", path.rstrip("/") + "/"
                    if a.startswith(b) or b.startswith(a):
                        raise No("already", path=at)
                s = self.st(True)
                rid = s["n"] = int(s.get("n") or 0) + 1
                s.setdefault("roots", []).append(
                    {"id": rid, "path": path, "dev": st.st_dev, "ino": st.st_ino, "dir": is_dir, "by": name,
                     "at": list(self._now()), "wall": int(time.time()), "roles": roles, "accounts": names, "new": True})
                self._save()
            try:
                self._no_mounts(path)
                copies = self._copies(path, st.st_ino, is_dir)
                self._apply()                     # closed first: nothing new opens it while it is looked at
                if (why := self._away().get(rid)) is not None:       # the kernel could not take it, or did not close it
                    raise No("place", detail=str(why)[:400])
                bad = survey(path, st.st_dev) if is_dir else None
                if bad is not None:
                    raise No(bad[0], path=bad[1])
                held = self.book().holders(_root_of(self._root(rid)))
                if held:
                    raise No("held", holders=[[h.pid, str(h.comm)[:32], h.uid] for h in held[:20]], n=len(held))
                self._no_mounts(path)             # what was mounted before it was closed, and after looking
            except Leaving:                       # it stays marked as new: the next gate lets it go
                raise
            except BaseException:
                self._forget_root(rid)
                raise
            with self.lock, self._going:
                if self._left:                    # still marked as new: the next gate lets it go
                    raise Leaving(tr("Arx's gate is restarting; repeat it in a moment"))
                self._root(rid).pop("new", None)
                self._save()
        finally:
            self.work.release()
        self._note("add", path=path, account=name, id=rid)
        self._run()
        waits = sorted(self.wait_of(n) for n in signers(self._photos(), None, "operator"))
        return {"id": rid, "wait": int(waits[1]) if len(waits) > 1 else 0,
                **({"copies": [str(x)[:400] for x in copies[:20]], "ncopies": len(copies)} if copies else {})}

    def _copies(self, path: str, ino: int, is_dir: bool) -> list[str]:
        """The btrfs snapshots that already hold that folder: they close with it."""
        tell = getattr(self.book(), "copies_of", None)
        if tell is None:
            return []
        try:
            return tell(path, ino, is_dir)
        except OSError as e:
            raise No("place", detail=str(e)[:400]) from e

    @staticmethod
    def _no_mounts(path: str) -> None:
        if (at := mounted_below(path)) is not None:
            raise No("mount", path=at)

    def _forget_root(self, rid: int) -> None:
        """An `add` taken back. The kernel first: until it lets go of it, the record has it, marked as new."""
        said = None
        try:
            self._apply(without=rid)
        except Leaving:                           # the next gate lets it go
            return
        except (OSError, ValueError) as e:        # the round tries again
            said = str(getattr(e, "why", None) or e)
        with self.lock:
            s = self.st(True)
            s["roots"] = [r for r in self.roots() if r["id"] != rid]
            s["readers"] = [r for r in s.get("readers") or [] if r["root"] != rid]
            self._save()
        self._hint()
        self._boot_list()
        if said is None:
            try:
                self._readers()
            except (OSError, ValueError) as e:
                said = str(getattr(e, "why", None) or e)
        if said is not None:
            self.armed, self.why = False, said

    # ── what needs two signatures ────────────────────────────────────────────
    def _target(self, path) -> dict:
        path = clean_path(path)
        r = next((r for r in self.roots() if r["path"] == path), None)
        if r is None:
            if self._orphaned():
                raise No("orphaned", path=path)
            raise self._nobody(path)
        return r

    def _remove(self, req: dict, pid) -> dict:
        name, _p, ident = self._pass(req, pid, "configure", action("remove", clean_path(req.get("path"))))
        r = self._target(req.get("path"))
        return {"id": self._new_request("remove", name, ident, {"root": r["id"], "path": r["path"]})["id"]}

    def _reader(self, req: dict, pid) -> dict:
        unit, on = str(req.get("unit") or ""), bool(req.get("on"))
        name, _p, ident = self._pass(req, pid, "configure", action("reader", unit, clean_path(req.get("path")), on))
        r = self._target(req.get("path"))
        have = [x for x in self.st().get("readers") or [] if x["unit"] == unit and x["root"] == r["id"]]
        if not on:
            if not have:
                raise No("not_reader")
            return {"id": self._new_request("unread", name, ident,
                                            {"unit": unit, "root": r["id"], "path": r["path"]})["id"]}
        if have and not have[0].get("changed"):
            raise No("reader_already")
        if not _UNIT.match(unit) or RUN_FOR_OTHERS.match(unit):
            raise No("unit")
        if len(self.st().get("readers") or []) >= READERS_MAX:
            raise No("full")
        mark = self.bus.print_of(unit)
        if mark is None:
            raise No("unit_unknown")
        return {"id": self._new_request("reader", name, ident, {"unit": unit, "root": r["id"], "path": r["path"],
                                                                "print": mark})["id"]}

    def _budget(self, req: dict, pid) -> dict:
        hour, day = req.get("hour"), req.get("day")
        name, _p, ident = self._pass(req, pid, "configure", action("budget", hour, day))
        with self.lock:                           # compared and written at once: another one may be changing it
            now = self.limits()
            new = {"hour": now["hour"] if hour is None else hour, "day": now["day"] if day is None else day}
            if any(type(x) is not int for x in new.values()) or not (
                    MIB <= new["hour"] <= HOUR_MAX_MIB * MIB and new["hour"] <= new["day"] <= DAY_MAX_MIB * MIB):
                raise No("budget")
            signed = self.active() and (new["hour"] > now["hour"] or new["day"] > now["day"])
            if not signed:
                self.st(True)["limits"] = new
                self._save()
        if signed:
            return {"id": self._new_request("budget", name, ident, new)["id"]}
        self._note("budget", account=name, **new)
        return {"limits": new}

    def _ask(self, req: dict, pid) -> dict:
        path = clean_path(req.get("path"))
        reason = printable(str(req.get("reason") or "")).strip()
        name, photo, ident = self._pass(req, pid, "window", action("release", path, reason))
        root = self._in(path) if path else None
        if root is None:
            raise self._nobody(path)
        if not may_work(photo, name, root):
            raise No("not_yours")
        if ident[0] == 0:
            raise No("root")
        if (out := self._out(root)) is not None:
            raise No("unarmed", detail=out)
        if not REASON_MIN <= len(reason) <= REASON_MAX:
            raise No("reason")
        try:
            if os.path.realpath(path) != path:
                raise No("link", path=os.path.realpath(path))
            st = os.lstat(path)
        except OSError:
            raise No("path") from None
        if not stat.S_ISREG(st.st_mode):
            raise No("not_file")
        if st.st_size > (most := copy_max()):
            raise No("size", max=most)
        r = self._new_request("release", name, ident, {"path": path, "root": root["id"], "reason": reason}, "hashing")
        if not self._job(r, "hash"):
            self._fail(r["id"], "start")
            raise No("start")
        return {"id": r["id"]}

    def _sign(self, req: dict, pid) -> dict:
        rid, yes, sha = str(req.get("id") or ""), bool(req.get("yes")), str(req.get("sha") or "")
        name, _photo, ident = self._pass(req, pid, "accounts", sign_action(rid, sha, yes))
        self.look()
        self._expire()
        with self.lock:
            r, photos = self._req(rid), self._photos()
            if r is None:
                raise No("none")
            if r["state"] != "waiting" and not (not yes and r["state"] in ("hashing", "approved")):
                raise No("state", state=r["state"])
            role = (photos.get(r["by"]) or {}).get("role")
            above = signers(photos, r["by"], role)
            if not yes:
                if name != r["by"] and name not in above:
                    raise No("not_above")
                r["state"], r["at"], r["why"] = "denied", list(self._now()), name
                self._save()
            else:
                if sha != r["sha"]:
                    raise No("changed")
                if name == r["by"]:
                    raise No("own")
                if name not in above:
                    raise No("not_above")
                if ident[1] == r["ses"]:
                    raise No("same_session")
                if any(s["by"] == name for s in r["signs"]):
                    raise No("signed")
                if (left := self.wait_of(name)) > 0:
                    raise No("young", wait=int(left))
                # the one that was already there counts only if it could still sign now
                r["signs"] = [s for s in r["signs"] if s["by"] in above and self.wait_of(s["by"]) <= 0]
                r["signs"].append({"by": name, "ses": ident[1], "auid": ident[0], "wall": int(time.time())})
                if len(r["signs"]) >= 2:
                    r["state"], r["at"] = "approved", list(self._now())
                self._save()
            state, names = r["state"], [s["by"] for s in r["signs"]]
        self._note("sign" if yes else "deny", **{**self._brief(r), "signer": name, "n": len(names)})
        if state == "approved" and r["kind"] in DONE_BY_GATE:
            self._do(r)
        with self.lock:
            return {"state": r["state"], "n": len(names), "kind": r["kind"], "detail": r.get("why") if yes else None}

    # ── doing what was signed ────────────────────────────────────────────────
    def _fail(self, rid: str, why: str) -> None:
        with self.lock:
            r = self._req(rid)
            if r is None or r["state"] in ("failed", "done", "denied", "expired"):
                return
            r["state"], r["at"], r["why"] = "failed", list(self._now()), str(why)[:200]
            self._save()
        self._note("failed", **{**self._brief(r), "why": r["why"]})

    def _do(self, r: dict, state: str = "approved") -> None:
        """What two people signed, done by the gate itself. Whoever finds it in another state does nothing: the one that
        signed last and the round can both get here."""
        kind, d = r["kind"], r["detail"]
        if kind == "release":
            most = copy_max()                     # what was free when it was asked for may not be now
            with self.lock:
                if r["state"] != state:
                    return
                r["tries"] = int(r.get("tries") or 0) + 1
                over, big = r["tries"] > TRIES, int(d.get("size") or 0) > most
                if not over and not big:
                    r["state"] = "copying"
                self._save()
            if big and not over:
                self._fail(r["id"], f"size:{most}")
            elif over or not self._job(r, "copy"):
                self._fail(r["id"], "start")
            return
        if not self.work.acquire(timeout=30):
            return                                # still approved: the round does it
        try:
            if r["state"] != state or self._left:       # still approved: the next gate does it
                return
            if kind == "remove":
                if self._root(d["root"]) is not None:
                    self._end_rooms(d["root"])
                    self._take_out(d["root"])
                note = ("remove", {"path": d["path"], "id": d["root"]})
            elif kind in ("reader", "unread"):
                with self.lock:
                    s = self.st(True)
                    rest = [x for x in s.get("readers") or [] if (x["unit"], x["root"]) != (d["unit"], d["root"])]
                    if kind == "reader" and self._root(d["root"]) is not None:
                        rest.append({"unit": d["unit"], "root": d["root"], "by": r["by"], "at": list(self._now()),
                                     "wall": int(time.time()), "print": d["print"]})
                    s["readers"] = rest
                    self._save()
                self._refresh_readers(force=True)
                note = (kind, {"unit": d["unit"], "path": d["path"]})
            else:
                with self.lock:
                    self.st(True)["limits"] = {"hour": d["hour"], "day": d["day"]}
                    self._save()
                note = ("budget", {"hour": d["hour"], "day": d["day"]})
            with self.lock:                       # before anybody who waits for `work` looks at its state
                r["state"], r["at"] = "done", list(self._now())
                self._save()
        except Leaving:                           # still approved: the next gate does it
            return
        except (OSError, ValueError) as e:
            self._fail(r["id"], str(getattr(e, "why", None) or e))
            return
        finally:
            self.work.release()
        self._note(note[0], account=r["by"], signers=[s["by"] for s in r["signs"]], **note[1])

    def _take_out(self, rid: int) -> None:
        """Out of custody. The kernel first: the record never says «free» of something that is still closed."""
        with self.lock:
            s = self.st(True)
            before, readers = list(s.get("roots") or []), list(s.get("readers") or [])
            s["roots"] = [r for r in before if r["id"] != rid]
            s["readers"] = [r for r in readers if r["root"] != rid]
            try:
                self._apply()
            except (OSError, ValueError) as e:
                s["roots"], s["readers"] = before, readers
                self.armed, self.why = False, str(getattr(e, "why", None) or e)     # the round closes it again
                raise
            for told in (self.absent, self.noted, self.moved):
                told.pop(rid, None)
            self._save()
        self._hint()
        self._readers()

    # ── jobs: the fingerprint of a file and its copy ─────────────────────────
    def _ran(self, unit: str, what: str, auid) -> None:
        """A unit this gate is about to ask systemd for: the rest of Arx knows by this which ones are its own. The last
        ones stay after they end, because what they did may be read later. Whoever calls saves it."""
        st = self.st(True)
        rows = [x for x in st.get("ran") or [] if isinstance(x, dict) and x.get("unit") != unit]
        live = {r.get("unit") for r in st.get("rooms") or []} | \
            {(r.get("job") or {}).get("unit") for r in st.get("reqs") or [] if r.get("state") in ("hashing", "copying")}
        past = [x["unit"] for x in rows if x["unit"] not in live]
        gone = set(past[:max(0, len(past) - RAN_MAX)])
        st["ran"] = [x for x in rows if x["unit"] not in gone] + \
            [{"unit": unit, "what": what, "auid": auid, "wall": int(time.time())}]

    def _came(self, unit: str, pid: int) -> None:
        """The main process of that unit presented itself. The first time counts: later it only connects again."""
        for x in self.st().get("ran") or []:
            if x.get("unit") == unit and x.get("pid") != pid:
                x.update(pid=pid, joined=int(time.time()))

    def _job(self, r: dict, mode: str) -> bool:
        from arx.modules import custodyroom
        unit = custodyroom.unit_name(mode, r["id"])
        with self.lock:
            r["job"] = {"unit": unit, "mode": mode, "at": list(self._now())}
            self._ran(unit, mode, r.get("auid"))
            self._save()
        ok = self.bus.start(unit, custodyroom.job_props(r["id"], mode, r["by"]))
        self._run()
        return ok

    def _job_said(self, link: _Link, d: dict) -> None:
        with self.lock:
            self.jobs.pop(link.cg, None)
        with contextlib.suppress(OSError, ValueError):
            self._readers()                       # it has read: it cannot read any more
        with self.lock:
            r = self._req(link.id)
        link.over = True
        if r is None:
            return
        if d.get("error"):
            self._fail(r["id"], str(d["error"]))
        elif link.what == "hash":
            sha, size = d.get("sha256"), d.get("size")
            good = re.fullmatch(r"[0-9a-f]{64}", str(sha)) and type(size) is int
            with self.lock:
                if r["state"] != "hashing":       # denied or expired while it was read
                    return
                if not good:
                    self._fail(r["id"], "job")
                    return
                r["detail"].update({"sha256": sha, "size": size})
                r["sha"], r["state"], r["at"] = request_sha(r), "waiting", list(self._now())
                self._save()
            self._note("request", **self._brief(r))
        else:
            with self.lock:
                if r["state"] != "copying":
                    return
                r["state"], r["at"] = "done", list(self._now())
                r["out"] = str(d.get("out") or "")[:4300]
                self._save()
            link.say({"keep": USE_S})
            self._note("released", **{**self._brief(r), "signers": [s["by"] for s in r["signs"]]})

    # ── rooms ────────────────────────────────────────────────────────────────
    def _open(self, req: dict, pid) -> dict:
        root = self._target(req.get("path"))
        name, photo, ident = self._pass(req, pid, "window", action("work", root["path"]))
        if not may_work(photo, name, root):
            raise No("not_yours")
        if ident[0] == 0:
            raise No("root")
        if root.get("new"):
            raise No("busy")
        if (out := self._out(root)) is not None:
            raise No("unarmed", detail=out)
        from arx.modules import custodyroom, selfprotect
        start = (selfprotect._stat(pid) or (None, None))[1]
        if start is None:
            raise No("session")
        with self.lock:
            rooms = self.st(True).setdefault("rooms", [])
            if len(rooms) >= ROOMS_MAX or sum(1 for r in rooms if r["account"] == name) >= ROOMS_EACH:
                raise No("rooms")
            rid = secrets.token_hex(3)
            room = {"id": rid, "unit": custodyroom.unit_name("room", rid), "root": root["id"], "account": name,
                    "auid": ident[0], "ses": ident[1], "at": list(self._now()), "wall": int(time.time()),
                    "state": "opening", "cli": [pid, start], "seen": 0, "programs": [], "files": []}
            rooms.append(room)
            self._ran(room["unit"], "room", ident[0])
            self._save()
        if not self.bus.start(room["unit"], custodyroom.room_props(rid, root["path"], bool(root.get("dir", True)), name)):
            self._room_over(rid, "start")
            raise No("start")
        self._run()
        return {"id": rid, "sock": custodyroom.socket_path(rid)}

    def _room(self, rid) -> dict | None:
        return next((r for r in self.st().get("rooms") or [] if r.get("id") == rid), None)

    def _join(self, req: dict, pid) -> dict:
        """The main process of a room or of a job presents itself. It is who it says only if it is the main process of
        that unit now. Its connection stays: everything else is said by it."""
        rid, what = str(req.get("id") or ""), str(req.get("what") or "")
        if not _ID.match(rid) or what not in ("room", "hash", "copy"):
            raise No("none")
        from arx.modules import custodyroom
        unit = custodyroom.unit_name(what, rid)
        main = self.bus.main(unit)
        if main is None or main[0] != pid:
            raise No("unit")
        shell = self.bus.shell(unit) if what == "room" else None
        with self.lock:
            if what == "room":
                room = self._room(rid)
                root = self._root(room["root"]) if room else None
                again = bool(room) and room["state"] == "open" and room.get("pid") == pid and room.get("cg") == shell
                if root is None or not (again or room["state"] == "opening"):
                    raise No("none")
                room["pid"] = pid
                self._came(unit, pid)
                self._save()
                reply = {"root": root["path"], "dev": root["dev"], "ino": root["ino"], "dir": bool(root.get("dir", True)),
                         "uid": room["auid"], "cli": room["cli"], "account": room["account"], "again": again}
            else:
                r = self._req(rid)
                if r is None or r["kind"] != "release" or (r.get("job") or {}).get("mode") != what \
                        or r["state"] != ("hashing" if what == "hash" else "copying"):
                    raise No("none")
                root = self._root(r["detail"]["root"])
                if root is None:
                    raise No("none")
                again = False
                self.jobs[main[1]] = root["id"]
                self._came(unit, pid)
                self._save()
                reply = {"root": root["path"], "dev": root["dev"], "ino": root["ino"], "path": r["detail"]["path"],
                         "dir": bool(root.get("dir", True)), "uid": r["auid"], "max": COPY_MAX,
                         "sha256": r["detail"].get("sha256"), "size": r["detail"].get("size")}
        if what != "room":
            self._readers()
        # the number of its disk is not the one it went into custody with if the disk was mounted again since
        if (dev := self.book().device(root["id"])) is not None:
            reply["dev"] = dev
        link = _Link(self._keep(), what, rid, pid, main[1])
        link.open = again
        with self.lock:
            old, self.links[rid] = self.links.get(rid), link
            self.cut.pop(rid, None)
        if old is not None:
            old.close()
        self._run()
        return reply

    def _keep(self):
        """The connection being answered, kept after the answer (it is one more open connection of the gate)."""
        from arx.modules import peerid
        c = self.k._tl.peer[2]
        s = socket.socket(fileno=os.dup(c.fileno()))
        s.settimeout(5)
        peerid.track(s)
        return s

    def _room_said(self, link: _Link, d: dict) -> None:
        with self.lock:
            room = self._room(link.id)
        if room is None:
            link.over = True
            return
        if d.get("ready") and not link.open:
            try:
                cg = self.bus.shell(room["unit"])
                if cg is None:
                    raise ValueError(tr("the room has no cgroup of its own"))
                with self.lock:
                    room["cg"] = cg
                self.book().open_room(cg, room["root"])
            except (OSError, ValueError) as e:
                link.say({"open": False, "detail": str(getattr(e, "why", None) or e)[:400]})
                self._room_over(link.id, "refused")
                return
            with self.lock:
                room["state"], room["at"] = "open", list(self._now())
                self._save()
            link.open = True
            self._note("room_open", id=room["id"], account=room["account"], path=(self._root(room["root"]) or {}).get("path"))
            link.say({"open": True, "limits": self.limits()})
            return
        if not link.open:
            return
        if "lease" in d:
            self._give([(link, max(0, min(d["lease"], LEASE)) if type(d["lease"]) is int else 0)])
        for k in ("programs", "files"):
            for x in d.get(k) or []:
                have = room.setdefault(k, [])
                if isinstance(x, str) and x not in have and len(have) < SEEN_MAX:
                    have.append(x[:300])
        if d.get("done"):
            with self.lock:
                unused = d["unused"] if type(d.get("unused")) is int else 0
                unused = max(0, min(unused, LEASE, int(room.get("seen") or 0)))
                room["seen"] = int(room.get("seen") or 0) - unused
                give_back(self.st(True).setdefault("spent", {}).setdefault(room["account"], {}), self._now()[1], unused)
            self._room_over(link.id, "closed")

    def _shown(self, account: str) -> dict:
        """What that account has been shown: what is written down without the part that is not shown yet."""
        kept = (self.st().get("spent") or {}).get(account) or {}
        real = {k: list(v) if isinstance(v, list) else v for k, v in kept.items()}
        if account in self.ahead:
            give_back(real, *self.ahead[account])
        return real

    def _settle(self, account: str | None = None) -> None:
        """What was written down ahead and nobody was shown goes back (the caller saves it)."""
        for name in [account] if account is not None else list(self.ahead):
            if name in self.ahead:
                give_back(self.st(True).setdefault("spent", {}).setdefault(name, {}), *self.ahead.pop(name))

    def _grant(self, account: str, want: int, free: bool) -> tuple[dict | None, bool]:
        """(what that account may show now, does it have to be saved first). It is always written down before it is
        shown, some more than what was asked for, so that most answers write nothing. None: more has to be written down
        and it is not the time (`free`)."""
        seen, lim, real = self._now()[1], self.limits(), self._shown(account)
        at, left = self.ahead.get(account, (seen, 0))
        got = lease(real, lim, seen, want)
        n = got["lease"]
        if n <= 0:
            return got, False
        more = n > left or int(at // 3600) != int(seen // 3600)
        if more:
            if not free:
                return None, False
            left = n + max(0, min(max(4 * LEASE, lim["hour"] // 16) - n, lim["hour"] - real["h"][1],
                                  lim["day"] - real["d"][1]))
        left -= n
        self.ahead[account] = (seen, left)
        real["h"][1] += left
        real["d"][1] += left
        self.st(True).setdefault("spent", {}).setdefault(account, {}).update(real)
        return got, more

    def _give(self, asks: list) -> None:
        """Answers the rooms that ask how much they may show, all with one save at most. The ones that need a save too
        soon after the last one wait for their turn."""
        said, keep = [], False
        with self.lock:
            if self._stopping:
                return                            # the next gate answers them
            free = time.monotonic() - self._kept_at >= KEEP_S
            for link, want in asks:
                room = self._room(link.id)
                if room is None or link.over:
                    continue
                got, more = self._grant(room["account"], want, free)
                if got is None:
                    self._asks.append((link, want))
                    continue
                keep = keep or more
                room["seen"] = int(room.get("seen") or 0) + got["lease"]
                said.append((link, room, got))
            if keep:
                self._save()
                self._kept_at = time.monotonic()
            hour = int(self._now()[1] // 3600)
        for link, room, got in said:
            link.say(got)
            if got.get("warn") or got.get("resume_in"):
                full = bool(got.get("resume_in"))
                self._once(("budget", room["account"], full, hour), "seen", id=room["id"], account=room["account"],
                           full=full)

    def _give_later(self) -> None:
        if self._asks and time.monotonic() - self._kept_at >= KEEP_S:
            asks, self._asks = self._asks, []
            self._give(asks)

    def _once(self, key, what: str, **extra) -> None:
        if key not in self._said:
            if len(self._said) > 500:
                self._said.clear()
            self._said[key] = True
            self._note(what, **extra)

    def _room_over(self, rid: str, why: str) -> None:
        with self.lock:
            room = self._room(rid)
            if room is None:
                return
            self.st()["rooms"] = [r for r in self.st()["rooms"] if r["id"] != rid]
            if all(r["account"] != room["account"] for r in self.st()["rooms"]):
                self._settle(room["account"])
            link = self.links.pop(rid, None)
            self.cut.pop(rid, None)
            self._save()
        if link is not None:
            link.over = True
            link.close()
        self.bus.stop(room["unit"])
        if room.get("cg") and self._book is not None:
            with contextlib.suppress(OSError, ValueError):
                self._book.close_room(room["cg"])
        if room["state"] == "open":
            self._note("room_close", id=rid, account=room["account"], path=(self._root(room["root"]) or {}).get("path"),
                       why=why, seen=room.get("seen") or 0, programs=(room.get("programs") or [])[:40],
                       files=(room.get("files") or [])[:40], n_programs=len(room.get("programs") or []),
                       n_files=len(room.get("files") or []))
        else:
            self._note("room_failed", id=rid, account=room["account"], why=why)

    def _end_rooms(self, root: int) -> None:
        for r in [r for r in self.st().get("rooms") or [] if r["root"] == root]:
            link = self.links.get(r["id"])
            if link is not None and link.say({"close": "removed"}):
                until = time.monotonic() + 8
                while self._room(r["id"]) is not None and time.monotonic() < until:
                    if threading.current_thread() is self._thread:
                        self._wait([link], None, 0.2)          # nobody else reads what the room answers
                    else:
                        time.sleep(0.1)
            self._room_over(r["id"], "removed")

    # ── the round ────────────────────────────────────────────────────────────
    def tick(self) -> None:
        """Every turn of the gate: only what costs nothing."""
        if self._stopping:
            return
        self._ticks += 1
        accts = getattr(self.k, "accts", None)
        if accts is not self._looked or not self._ticks % 30:
            self._looked = accts
            self.look()
        self._keep_deep()
        self._boot_list()
        if self._ticks % 30 == 1:
            self._boot_left()
        if not self.active():
            return
        if not self.armed and time.monotonic() >= self._next_arm and self.work.acquire(blocking=False):
            try:                                  # with a change under way, that change does it or takes it back
                self._arm()
            finally:
                self.work.release()
        self._run()
        self._expire()
        if self._book is None or not self.armed:
            return
        if self._first is None and time.monotonic() >= self._first_due and self._stands():
            self._look_first()
        self._negations(self._book.poll())
        coming = {r["id"] for r in self.roots() if r.get("new")}
        now, moved, notes = self._book.look()
        coming |= {r["id"] for r in self.roots() if r.get("new")}      # not in custody yet: its `add` answers for it
        now, moved, notes = ({k: v for k, v in x.items() if k not in coming} for x in (now, moved, notes))
        for rid, why in now.items():
            if rid not in self.absent and (r := self._root(rid)):
                self._note("absent", path=r["path"], why=str(why)[:200])
        for rid, text in notes.items():
            if self.noted.get(rid) != text and (r := self._root(rid)):
                self._note("noted", path=r["path"], why=str(text)[:600], moved=rid in moved)
        for rid in (set(self.absent) | set(self.moved)) - set(now) - set(moved):
            if r := self._root(rid):
                self._note("back", path=r["path"])
        self.absent, self.noted = now, notes
        if moved != self.moved:                   # the rest of Arx leaves it alone where it is
            self.moved = moved
            self._hint()

    def _negations(self, got: list[dict]) -> None:
        from arx.modules import selfprotect
        for d in got or []:
            if d.get("pid") and selfprotect.is_service(d["pid"]):
                self.own += int(d.get("n") or 1)
                continue
            r = self._root(d.get("root"))
            self.k._event("custody_refused", path=r["path"] if r else None, uid=d.get("uid"),
                          comm=str(d.get("comm") or "")[:32], op=str(d.get("op") or "")[:16], n=int(d.get("n") or 1))

    def _run(self) -> None:
        """The thread of the desk, only while there is something in custody or somebody connected."""
        with self.lock:
            if self._stopping or (not self.active() and not self.links):
                return
            if self._thread is not None and self._thread.is_alive():
                self._poke()
                return
            if self._pipe is None:
                self._pipe = os.pipe()
                for fd in self._pipe:
                    os.set_blocking(fd, False)
            from arx.modules import vitals
            self._thread = threading.Thread(target=vitals.keep, args=(self._patrol,), name="arx-gate-custody", daemon=True)
            try:
                self._thread.start()
            except RuntimeError:                 # no tasks left now: the next turn tries again
                self._thread = None

    def _poke(self) -> None:
        if self._pipe is not None:
            with contextlib.suppress(OSError):
                os.write(self._pipe[1], b"x")

    def stop(self) -> None:
        self._stopping = True
        self._poke()
        t = self._thread
        if t is not None and t is not threading.current_thread():
            t.join(3)
            if t.is_alive():
                return
        pipe, self._pipe = self._pipe, None
        for fd in pipe or ():
            os.close(fd)

    _stopping = _left = False

    def _patrol(self) -> None:
        from arx.modules import vitals
        from arx.modules import selfprotect
        watch, at = _Watch(selfprotect._cg_opendir), 0.0
        try:
            while not self._stopping:
                with self.lock:
                    links = list(self.links.values())
                    if not self.active() and not links:
                        self._thread = None
                        return
                busy = links or any(r.get("state") == "opening" for r in self.st().get("rooms") or [])
                try:
                    if time.monotonic() >= at:
                        self.round(watch)
                        at = time.monotonic() + (5.0 if busy else PATROL_S)
                    soon = min(at, self._kept_at + KEEP_S) if self._asks else at
                    if self._wait(links, watch, max(0.05, soon - time.monotonic())):
                        watch.keep(self._watched())
                        self._refresh_readers()
                    self._give_later()
                except Exception as err:  # noqa: BLE001 - one bad turn does not leave the rooms alone
                    vitals.swallowed("custody.Desk._patrol", err)
                    time.sleep(0.5)
        finally:
            watch.close()

    def _wait(self, links: list, watch, timeout: float) -> bool:
        """Attends to whoever speaks. True if a cgroup was created where a reader's lives."""
        eye = watch.fd if watch is not None else -1
        fds = [self._pipe[0], *([eye] if eye >= 0 else []), *[x for x in links if x.fileno() >= 0]]
        got = fdwait.wait(fds, (), timeout)[0]
        if self._pipe[0] in got:
            with contextlib.suppress(OSError):
                os.read(self._pipe[0], 4096)
        for link in [x for x in got if isinstance(x, _Link)]:
            said = link.lines()
            for d in said or []:
                (self._room_said if link.what == "room" else self._job_said)(link, d)
            if said is None:
                self._gone(link)
        if eye >= 0 and eye in got:
            watch.drain()
            return True
        return False

    def _gone(self, link: _Link) -> None:
        """The other end went away."""
        with self.lock:
            if self.links.get(link.id) is link:
                del self.links[link.id]
        link.close()
        if link.what == "room":
            self._room_over(link.id, "ended")
        elif not link.over:
            self._job_said(link, {"error": "job"})

    def _unit_ready(self, req: dict, _pid) -> dict:
        """A service is about to start (its drop-in of Arx asks): its cgroup is noted before the answer."""
        unit = str(req.get("unit") or "")
        if not _UNIT.match(unit):
            raise No("unit")
        reader = any(r["unit"] == unit for r in self.st().get("readers") or [])
        if self.armed:
            self._refresh_readers(only=unit if reader else None)      # by another of its names: all of them
        return {"active": self.active(), "armed": self.armed, "reader": reader}

    def _refresh_readers(self, force: bool = False, only: str | None = None, brief: bool = False) -> None:
        """Which cgroup each declared service has now, and whether it is still defined as it was signed. `brief`: systemd
        is asked no more once it does not answer or takes long."""
        with self._cg_lock:
            said = self._look_readers(force, only, time.monotonic() + BRIEF_S if brief else None)
        for r in said:
            self._note("reader_changed", unit=r["unit"], path=(self._root(r["root"]) or {}).get("path"))

    def _look_readers(self, force: bool, only: str | None, end: float | None) -> list[dict]:
        changed, said = force, []
        units: dict[str, list] = {}
        for r in self.st().get("readers") or []:
            if only in (None, r["unit"]):
                units.setdefault(r["unit"], []).append(r)
        for unit, entries in units.items():
            got = self.bus.show(unit, ("ControlGroup", "Slice"))
            if end is not None and (got is None or time.monotonic() > end):
                break
            if got is None:
                continue
            if got.get("Slice"):
                self._slices[unit] = str(got["Slice"])
            cg = str(got.get("ControlGroup") or "")
            num = self.bus.cgid(cg) if cg else None
            new, old = (num, cg) if num else None, self.cgs.get(unit)
            if new == old and not force:
                continue
            mark = self.bus.print_of(unit)
            odd = [r for r in entries if mark is not None and bool(r.get("changed")) != (mark != r["print"])]
            if odd:                               # each folder it reads was signed on its own
                with self.lock:
                    for r in odd:
                        r["changed"] = mark != r["print"]
                    self._save()
                said += [r for r in odd if r["changed"]]
            if new and (mark is not None or new == old):
                self.cgs[unit] = new
            else:                                 # not running, or how it is defined is not known now: the next round
                self.cgs.pop(unit, None)
            changed = True
        for unit in set(self.cgs) - {r["unit"] for r in self.st().get("readers") or []}:
            del self.cgs[unit]
            self._slices.pop(unit, None)
            changed = True
        if changed:
            self._readers()
        return said

    def _watched(self) -> set:
        """Where the cgroup of each reader is, or will be, created. While its slice does not exist, where that one will."""
        from arx.modules import selfprotect
        out = set()
        for r in self.st().get("readers") or []:
            cg = self.cgs.get(r["unit"])
            where = os.path.dirname(cg[1]) if cg else _slice_path(self._slices.get(r["unit"]) or "system.slice")
            while where.strip("/") and not selfprotect._cg_isdir(CGROUPS + where):
                where = os.path.dirname(where)
            out.add(CGROUPS + where.rstrip("/"))
        return out

    def _late(self, mark, most: float = OPENING_S) -> bool:
        """Did it have its minute to start? A mark of another epoch cannot be measured: yes."""
        gone = passed(mark, self._now())
        return gone is None or gone > most

    def round(self, watch=None) -> None:
        """What needs systemd: the readers, the rooms and jobs that ended on their own, and what was signed and is not
        done yet."""
        if self.armed:
            self._refresh_readers()
        if watch is not None:
            watch.keep(self._watched())
        for room in list(self.st().get("rooms") or []):
            rid = room["id"]
            got = self.bus.show(room["unit"], ("ActiveState",))
            if got is None:
                continue                          # systemd does not answer now
            alive = got.get("ActiveState") in ("active", "activating", "reloading")
            if not alive:
                if room["state"] == "opening" and rid not in self.links and not self._late(room["at"], STARTING_S):
                    continue                      # its unit is about to start
                self._room_over(rid, "ended")
            elif room["state"] == "opening" and rid not in self.links:
                if self._late(room["at"]):
                    self._room_over(rid, "late")
            elif rid not in self.links:           # the gate was restarted: it has a minute to come back
                if time.monotonic() - self.cut.setdefault(rid, time.monotonic()) > ORPHAN_S:
                    self._room_over(rid, "orphan")
        for r in list(self.st().get("reqs") or []):
            job = r.get("job") or {}
            if r["state"] in ("hashing", "copying") and r["id"] not in self.links and \
                    self._late(job.get("at")):
                self._fail(r["id"], "job") if r["state"] == "hashing" else self._do(r, "copying")
            elif r["state"] == "approved" and r["kind"] in DONE_BY_GATE and self._live(r):
                self._do(r)


# ── for the rest of Arx: what it does not open ───────────────────────────────
# `own`: in the gate, what its own desk has
_known: dict = {"here": None, "at": float("-inf"), "roots": [], "own": None}
KNOWN_S = 60.0
KNOWN_AGAIN_S = 10.0    # after a gate that did not answer


def _here() -> tuple:
    """The Arx this process works with now: what is remembered is of that one and no other."""
    from arx.modules import selfprotect
    return os.environ.get("ARX_STATE_DIR"), selfprotect.SOCK


def roots_now() -> list[str]:
    """What is in custody, as the gate says it. With nothing in custody this is one look at a file that is not there."""
    if _known["here"] != (here := _here()):
        _known.update(here=here, at=float("-inf"), roots=[], own=None)
    if _known["own"] is not None:
        return _known["own"]
    from arx.modules import selfprotect
    try:
        mark = os.stat(os.path.join(os.path.dirname(selfprotect.SOCK), HINT)).st_mtime_ns
    except OSError:
        _known.update(at=float("-inf"), roots=[])
        return []
    if mark != _known.get("mark") or time.monotonic() - _known["at"] >= KNOWN_S:
        r = selfprotect.ask_gate({"op": "custody_list"}, limit=1 << 20)
        ok = isinstance(r, dict) and bool(r.get("ok"))
        _known.update(at=time.monotonic() - (0.0 if ok else KNOWN_S - KNOWN_AGAIN_S), mark=mark)
        if ok:
            _known["roots"] = [x[k] for x in r.get("roots") or [] if isinstance(x, dict)
                               for k in ("path", "moved") if x.get(k)]
    return _known["roots"]


def roots_for_readers() -> list[str]:
    """What is in custody, for the parts of Arx that read files of the server. The gate itself has nothing to avoid."""
    return [] if _known["own"] is not None else roots_now()


UNIT_PREFIX = "arx-custody-"
_units: dict = {"silent": float("-inf"), "since": {}}      # when the gate did not answer; unit → first time not decided


def ran_now() -> list[dict] | None:
    """The units of rooms and jobs the gate asked for, as it says it now; None if it does not answer."""
    if time.monotonic() - _units["silent"] < KNOWN_AGAIN_S:
        return None
    from arx.modules import selfprotect
    r = selfprotect.ask_gate({"op": "custody_list"}, limit=1 << 20)
    if not isinstance(r, dict) or not r.get("ok"):
        _units["silent"] = time.monotonic()
        return None
    return [x for x in r.get("ran") or [] if isinstance(x, dict)]


def own_units(names) -> set[str]:
    """Which of those services are rooms or jobs of custody. The name says nothing: the gate has to have asked for that
    unit, and its main process has to be the one that presented itself. What cannot be known yet waits a moment."""
    names = {n for n in names if str(n).startswith(UNIT_PREFIX)}
    since = _units["since"]
    for n in set(since) - names:
        del since[n]
    if not names:
        return set()
    from arx import sdbus
    rows, own = ran_now(), set()
    by = {x.get("unit"): x for x in rows or []}
    for n in names:
        ours: bool | None = None
        if rows is not None:
            row = by.get(n)
            if row is None:
                ours = False
            else:
                d = sdbus.show(n, ("MainPID",))
                pid = str((d or {}).get("MainPID") or "") if d is not None else None
                if pid is None:
                    ours = None
                elif pid in ("", "0"):
                    ours = True                      # it has just ended
                elif row.get("pid"):
                    ours = pid == str(row["pid"])
                else:                                # asked for, and it did not present itself yet
                    ours = None
        if ours is None:
            ours = time.monotonic() - since.setdefault(n, time.monotonic()) < UNIT_FRESH_S
        else:
            since.pop(n, None)
        if ours:
            own.add(n)
    return own


def room_of(rows: list[dict], main, auid, at) -> str | None:
    """The room whose main process is that one and that was opening its shell for that person at that moment (epoch)."""
    if not main or auid is None or at is None:
        return None
    return next((str(x["unit"]) for x in rows if x.get("what") == "room" and x.get("pid") == main and
                 x.get("auid") == auid and x.get("joined") and x["joined"] - 2 <= at <= x["joined"] + SHELL_S), None)


def covers(path, real: bool = False) -> bool:
    """Is that file in custody? Arx does not open, copy or analyse it: the kernel would refuse it anyway. `real`: the
    path came from the kernel, with no links left to follow."""
    try:
        roots = roots_now()
        if not roots:
            return False
        p = os.fspath(path) if real else os.path.realpath(os.fspath(path))
    except (OSError, TypeError, ValueError):
        return False
    return any(p == r or p.startswith(r.rstrip("/") + "/") for r in roots)


def left_short(photos: dict) -> list[str]:
    """After taking an account or a mark away: what is in custody and is left without two people who can sign, said for
    whoever did it. Nothing if there is nothing in custody."""
    if not roots_now():
        return []
    from arx.modules import selfprotect
    r = selfprotect.ask_gate({"op": "custody_list"}, limit=1 << 20)
    out = []
    for x in (r or {}).get("roots") or []:
        lack = lacking(photos, x.get("roles") or [], x.get("accounts") or [])
        if lack is not None:
            out.append(tr("In {path}, which is in custody: {why}", path=printable(str(x.get("path"))),
                          why=lacking_text(lack)))
    return out


def within(folder: str) -> tuple[str, ...]:
    """What is in custody in a folder that Arx is about to copy, as beginnings of `path + "/"` with the name that the
    caller uses for that folder. Empty when there is nothing, so a copy of many files asks once."""
    try:
        roots = roots_now()
        if not roots:
            return ()
        top = os.path.realpath(folder).rstrip("/") + "/"
    except (OSError, TypeError, ValueError):
        return ()
    if any(top.startswith(r.rstrip("/") + "/") for r in roots):
        return (folder.rstrip("/") + "/",)
    return tuple(f"{folder.rstrip('/')}/{r[len(top):].rstrip('/')}/" for r in roots if r.startswith(top))


# ── texts ────────────────────────────────────────────────────────────────────
KIND_TEXT = {
    "protect-off": N_("turn self-protection off (arx protect off)"),
    "gate-off": N_("turn the gate off (arx gate off)"),
    "modules-off": N_("let any kernel module load (arx protect modules guard)"),
    "uninstall": N_("uninstall Arx"),
}
CHANGE_TEXT = {"new": N_("new account"), "role": N_("role"), "custodian": N_("custodian mark"), "status": N_("status"),
               "password": N_("password"), "keys": N_("security keys"), "words": N_("recovery words"),
               "authenticator": N_("authenticator"), "removed": N_("removed"), "clock": N_("the gate's clock restarted")}


def what_text(kind: str, d: dict) -> str:
    """What a request asks for, in one line."""
    path, unit = printable(str(d.get("path"))), printable(str(d.get("unit")))
    if kind == "release":
        return tr("take the file {path} out", path=path)
    if kind == "remove":
        return tr("take {path} out of custody", path=path)
    if kind == "reader":
        return tr("let the service {unit} read {path}", unit=unit, path=path)
    if kind == "unread":
        return tr("stop the service {unit} from reading {path}", unit=unit, path=path)
    if kind == "budget":
        return tr("raise what a terminal may show to {hour} MiB per hour and {day} MiB per day",
                  hour=int(d.get("hour") or 0) // MIB, day=int(d.get("day") or 0) // MIB)
    if kind == "protect-unlock":
        return tr("open a change window of {n} min in self-protection (arx protect unlock)", n=int(d.get("minutes") or 0))
    if kind == "protect-modules":
        return tr("open a window of {n} min to load kernel modules (arx protect modules unlock)", n=int(d.get("minutes") or 0))
    if kind == "downgrade":
        return tr("go back to an older version of Arx ({to})", to=printable(str(d.get("to"))))
    return tr(KIND_TEXT[kind]) if kind in KIND_TEXT else printable(str(kind))


def hold_text(r: dict) -> str:
    """Why an order that takes the protection away did not go on, and what to do."""
    d = r.get("detail")
    if r.get("id"):
        return tr("there are files in custody, so this needs the signature of two other people. The request is {id}: "
                  "each of them runs  arx custody approve {id}  in their own session (30 minutes), and then you repeat "
                  "this command (15 minutes).", id=r["id"])
    if d == "unverified":
        return tr("there are files in custody and the gate has not been able to check its record yet: wait for it "
                  "(arx protect status)")
    if d == "full":
        return tr("there are files in custody, so this needs the signature of two other people, and there are too many "
                  "requests now: wait for one to end or deny one (arx custody status, arx custody deny ID)")
    if d == "session":
        return tr("there are files in custody, so this needs the signature of two other people: ask for it from a login "
                  "session of the server (SSH or console)")
    return tr("there are files in custody, so this needs the signature of two other people: use your Arx account, from a "
              "login session of the server")


def hours(s: float) -> str:
    s = max(0, int(s))
    return tr("{h} h {m} min", h=s // 3600, m=s % 3600 // 60) if s >= 3600 else tr("{m} min", m=max(1, s // 60))


def lacking_text(x: dict) -> str:
    if x.get("remove"):
        return tr("nobody who can configure Arx would have two other people above them to sign, so it could never be taken "
                  "out of custody. Mark two accounts as custodians:  arx account custodian NAME on")
    have = ", ".join(printable(n) for n in x.get("have") or []) or tr("nobody")
    who = tr("the account {name}", name=printable(str(x["account"]))) if x.get("account") else \
        tr("the role {role}", role=printable(str(x.get("role"))))
    return tr("{who} could work in it, and two people above it are needed to sign what comes out; now there is: {have}. "
              "Mark accounts as custodians (arx account custodian NAME on), or leave that role out with --roles.",
              who=who, have=have)


ERRORS = {
    "grant": N_("your account was not confirmed for this (it needs its password and its second factor)"),
    "session": N_("this has to be asked from a login session of the server (SSH or console)"),
    "unverified": N_("the gate has not been able to check its own record yet: try again in a moment"),
    "path": N_("that is not a folder or a file that can be opened by its whole path"),
    "not_in": N_("that is not in custody (arx custody status)"),
    "not_yours": N_("your account cannot work with what is there (arx custody status says who can)"),
    "full": N_("there are too many now"),
    "busy": N_("another change of what is in custody is being made: try again in a moment"),
    "reason": N_("say why, in 8 to 200 characters (--reason)"),
    "not_file": N_("only files can be taken out, one by one"),
    "root": N_("you came in as root directly: come in as your own user and use sudo"),
    "unit": N_("that is not a service that can be a reader (it is not a .service, or it runs what others tell it to)"),
    "unit_unknown": N_("systemd does not know that service"),
    "not_reader": N_("that service is not a reader of it"),
    "reader_already": N_("that service can already read it"),
    "budget": N_("per hour from 1 to 1024 MiB, and per day at least that much and up to 8192 MiB"),
    "none": N_("there is no such request (arx custody status)"),
    "own": N_("it is your own request: two other people have to sign it"),
    "not_above": N_("your account cannot sign this request: it takes someone above whoever asks, or a custodian"),
    "same_session": N_("the request was made from this same session: sign it from your own"),
    "signed": N_("you had already signed it"),
    "changed": N_("the request is not the one you were shown: look at it again"),
    "rooms": N_("there are too many rooms open"),
    "start": N_("systemd could not start it (journalctl -u 'arx-custody-*')"),
    "op": N_("this gate does not know custody yet: restart it (systemctl restart arx-gate)"),
}


def size_text(most) -> str:
    return tr("it is bigger than what can be taken out at once now ({max} MiB)",
              max=(most if type(most) is int else COPY_MAX) // MIB)


def left_text() -> str:
    """What to say when the kernel still refuses for a gate that no longer runs."""
    return tr("a gate that no longer runs left folders closed, also for the rooms and services that should read them: they "
              "open when the server restarts")


def error_text(r: dict | None) -> str:
    if r is None:
        return tr("the gate does not answer (systemctl status arx-gate)")
    why = str(r.get("why") or "?")
    if why == "signers":
        return lacking_text(r.get("lacking") or {})
    if why == "held":
        rows = [f"  {h[0]}  {printable(str(h[1]))}  (uid {h[2]})" for h in r.get("holders") or [] if len(h) == 3]
        return tr("some processes have it open now; close them and try again:") + "\n" + "\n".join(rows)
    path, detail = printable(str(r.get("path"))), printable(str(r.get("detail") or "?"))
    if why == "size":
        return size_text(r.get("max"))
    if why == "orphaned":
        return tr("{path} is not in custody. If it is closed, it is what a gate that no longer runs left closed: it opens "
                  "when the server restarts", path=path)
    if why == "link":
        return tr("that path goes through a link; use the real one: {path}", path=path)
    if why == "place":
        return tr("that cannot be in custody: {detail}", detail=detail)
    if why == "ready":
        return tr("this server cannot keep files in custody now: {detail}", detail=detail)
    if why == "kernel":
        return tr("the kernel part of custody did not accept it: {detail}", detail=detail)
    if why == "unarmed":
        return tr("what is in custody is not ready now: {detail}", detail=detail)
    if why == "strayed":
        return tr("that is {path}, in custody, which was moved to {at}; put it back in its place", path=path, at=detail)
    if why == "already":
        return tr("it is already in custody, or inside or around something that is: {path}", path=path)
    if why == "big":
        return tr("{path} has more than a million files: put its folders in custody one by one", path=path)
    if why == "deep":
        return tr("there are more than 48 levels of folders: {path}", path=path)
    if why == "mount":
        return tr("another file system is mounted inside: {path}. Put it in custody on its own", path=path)
    if why == "image":
        return tr("the disk of {path} is {held}, and whoever reads that reads the folder: put the folder on a partition or "
                  "a volume of this server", path=path, held=printable(str(r.get("held"))))
    if why == "links":
        return tr("{path} has another name (a hard link) outside: remove that name first (find / -samefile …)",
                  path=path)
    if why == "who":
        return tr("there is no account called {account}", account=printable(str(r.get("account"))))
    if why == "state":
        return tr("that request is no longer waiting for signatures ({state})", state=state_text(str(r.get("state"))))
    if why == "young":
        return tr("your role, your mark or a factor of your account changed less than 72 hours ago: you can sign in {left}",
                  left=hours(r.get("wait") or 0))
    return tr(ERRORS[why]) if why in ERRORS else printable(why)


STATES = {"hashing": N_("reading the file"), "waiting": N_("waiting for signatures"), "approved": N_("signed"),
          "copying": N_("copying"), "done": N_("done"), "denied": N_("denied"), "expired": N_("out of time"),
          "failed": N_("failed")}
FAILS = {"start": N_("systemd could not start it"), "job": N_("the copy ended before finishing"),
         "changed": N_("the file is no longer the one that was signed"), "open": N_("could not open it with your user"),
         "away": N_("the folder in custody was not in its place"),
         "space": N_("there is no room in memory for the copy")}


def state_text(s: str) -> str:
    return tr(STATES[s]) if s in STATES else printable(s)


def fail_text(s) -> str:
    if m := re.fullmatch(r"size:(\d{1,15})", str(s)):
        return size_text(int(m.group(1)))
    return tr(FAILS[s]) if s in FAILS else printable(str(s or "?"))


OP_TEXT = {"read": N_("open"), "write": N_("change"), "names": N_("rename, link or delete"), "attr": N_("change the permissions of"),
           "mount": N_("mount over"), "trace": N_("look into a program that works with"),
           "leave": N_("write outside from a room of"), "socket": N_("speak from inside to outside about")}


def _f(kind: str, sev: str, detail: str, key: str, **target) -> dict:
    return {"kind": kind, "sev": sev, "detail": detail, "fp_key": f"{kind}:{key}",
            "target": {k: v for k, v in target.items() if v is not None}}


def event_findings(e: dict) -> list[dict]:
    """What an event of the desk says to people."""
    what = str(e.get("action") or "")[len("custody_"):]
    who = printable(str(e.get("account") or "?"))
    path = printable(str(e.get("path") or "?"))
    rid = printable(str(e.get("id") or "?"))
    names = ", ".join(printable(str(n)) for n in e.get("signers") or [])
    t = {"path": e.get("path"), "account": e.get("account")}
    if what == "add":
        return [_f("custody_changed", "med", tr("{who} put {path} in custody: it can only be used from a room of Arx "
                                               "(arx custody work), and a file only comes out with two signatures",
                                               who=who, path=path), f"add:{path}:{rid}", **t)]
    if what == "remove":
        return [_f("custody_changed", "high", tr("{path} is no longer in custody: {who} asked for it and it was signed by "
                                                "{names}. Whoever has permission over those files can read them again",
                                                path=path, who=who, names=names), f"remove:{path}:{rid}", **t)]
    if what in ("reader", "unread"):
        unit = printable(str(e.get("unit")))
        text = tr("the service {unit} can now read {path}, which is in custody: {who} asked for it and it was signed by "
                  "{names}", unit=unit, path=path, who=who, names=names) if what == "reader" else \
            tr("the service {unit} can no longer read {path}: {who} asked for it and it was signed by {names}",
               unit=unit, path=path, who=who, names=names)
        return [_f("custody_changed", "med", text,
                   f"{what}:{e.get('unit')}:{path}:{e.get('at')}", unit=e.get("unit"), **t)]
    if what == "budget":
        return [_f("custody_changed", "med", tr("a terminal may now show {hour} MiB per hour and {day} MiB per day of what "
                                               "is in custody ({who})", hour=int(e.get("hour") or 0) // MIB,
                                               day=int(e.get("day") or 0) // MIB, who=who), f"budget:{e.get('at')}", **t)]
    asked = what_text(str(e.get("kind")), e)
    if what == "request":
        more = tr(" ({size} bytes, sha256 {sha}). Reason: {reason}", size=e.get("size"), sha=str(e.get("sha256"))[:16],
                  reason=printable(str(e.get("reason")))) if e.get("kind") == "release" else ""
        return [_f("custody_request", "med", tr("{who} asks for two signatures to {what}", who=who, what=asked) + more + ". " +
                   tr("Whoever can sign it: arx custody approve {id}  (or  arx custody deny {id}), in the terminal of the "
                      "server, within 30 minutes", id=rid), rid, **t)]
    if what == "sign":
        return [_f("custody_request", "low", tr("{name} signed the request {id} of {who} to {what} ({n} of 2)",
                                               name=printable(str(e.get("signer"))), id=rid, who=who, what=asked,
                                               n=e.get("n")), f"{rid}:{e.get('n')}", **t)]
    if what == "deny":
        return [_f("custody_request", "med", tr("{name} denied the request {id} of {who} to {what}",
                                               name=printable(str(e.get("signer"))), id=rid, who=who, what=asked),
                   f"{rid}:no", **t)]
    if what == "expired":
        return [_f("custody_request", "low", tr("the request {id} of {who} to {what} ran out of time", id=rid, who=who,
                                               what=asked), f"{rid}:late", **t)]
    if what == "failed":
        return [_f("custody_request", "med", tr("the request {id} of {who} to {what} was not done: {why}", id=rid, who=who,
                                               what=asked, why=fail_text(e.get("why"))), f"{rid}:failed", **t)]
    if what == "done":
        return [_f("custody_request", "high", tr("{who} used the two signatures of the request {id} to {what}", who=who,
                                                id=rid, what=asked), f"{rid}:done", **t)]
    if what == "released":
        return [_f("custody_released", "med", tr("a copy of {path} was given to {who} (sha256 {sha}), signed by {names}. "
                                                "Reason: {reason}", path=path, who=who, sha=str(e.get("sha256"))[:16],
                                                names=names, reason=printable(str(e.get("reason")))), rid, **t)]
    if what == "refused":
        op = str(e.get("op"))
        if op == "lost":
            return []
        return [_f("custody_denied", "med", tr("the program {comm} (uid {uid}) tried to {op} {path}, which is in custody, and "
                                              "the kernel refused it ({n}). If it is a service that needs it: arx custody "
                                              "reader add SERVICE PATH. If not, look at who ran it",
                                              comm=printable(str(e.get("comm") or "?")), uid=e.get("uid"),
                                              op=tr(OP_TEXT[op]) if op in OP_TEXT else tr("use"), path=path, n=e.get("n")),
                   f"{e.get('uid')}:{e.get('comm')}:{op}:{path}", path=e.get("path"), uid=e.get("uid"),
                   comm=e.get("comm"))]
    if what == "room_open":
        return [_f("custody_room", "low", tr("{who} opened a room to work in {path}", who=who, path=path), f"{rid}:open", **t)]
    if what == "room_close":
        progs = ", ".join(printable(os.path.basename(str(p))) for p in (e.get("programs") or [])[:12]) or "—"
        return [_f("custody_room", "low", tr("the room of {who} in {path} closed: {seen} KiB shown, {files} files opened, "
                                            "programs: {programs}", who=who, path=path, seen=int(e.get("seen") or 0) // 1024,
                                            files=e.get("n_files") or 0, programs=progs), f"{rid}:close", **t)]
    if what == "room_failed":
        return [_f("custody_room", "low", tr("the room {who} asked for did not open", who=who), f"{rid}:failed", **t)]
    if what == "seen":
        text = tr("{who} has seen all that a terminal may show for now of what is in custody: their rooms wait for the next "
                  "hour", who=who) if e.get("full") else \
            tr("{who} has seen 80 % of what a terminal may show of what is in custody", who=who)
        return [_f("custody_room", "med", text, f"seen:{who}:{bool(e.get('full'))}:{e.get('at')}", **t)]
    if what == "signer":
        if e.get("change") == ["removed"]:
            return [_f("custody_alert", "high", tr("the account {who} was removed and there are files in custody: it can no "
                                                  "longer sign. If nobody of your team did it: arx account list", who=who),
                       f"signer:{who}:{e.get('at')}", **t)]
        change = ", ".join(tr(CHANGE_TEXT[c]) for c in e.get("change") or [] if c in CHANGE_TEXT)
        return [_f("custody_alert", "high", tr("the account {who} changed ({change}) and there are files in custody: it "
                                              "cannot sign for 72 hours. If nobody of your team did it: arx account list",
                                              who=who, change=change), f"signer:{who}:{e.get('at')}", **t)]
    if what == "reader_changed":
        return [_f("custody_alert", "high", tr("the service {unit} is not defined as when it was signed: it no longer reads "
                                              "{path}. If the change is yours, declare it again: arx custody reader add "
                                              "{unit} {path}", unit=printable(str(e.get("unit"))), path=path),
                   f"reader:{e.get('unit')}:{e.get('at')}", unit=e.get("unit"), **t)]
    if what == "left_out":
        prog = printable(str(e.get("program")))
        return [_f("custody_alert", "med", tr("{program} was accepted to read the kernel's memory or a raw disk, and it does not "
                                             "read them: there are files in custody, and that takes the signature of two "
                                             "other people. They give it by opening a change window: arx protect unlock",
                                             program=prog), f"left_out:{prog}", **t)]
    if what == "absent":
        return [_f("custody_alert", "high", tr("{path} is in custody and it is not in its place: {why}. Once it is back "
                                              "there it is closed there", path=path, why=printable(str(e.get("why")))),
                   f"absent:{path}", **t)]
    if what == "noted":
        return [_f("custody_alert", "high" if e.get("moved") else "med",
                   tr("{path} is in custody: {why}", path=path, why=printable(str(e.get("why")))),
                   f"noted:{path}:{e.get('why')}", **t)]
    if what == "first":
        units = ", ".join(printable(str(u)) for u in e.get("units") or ())
        return [_f("custody_alert", "med", tr("at the start of the server these units run before the services, and what is in "
                                             "custody may not be closed yet for them: {units}. They are not of the system "
                                             "or of a package. Look at what they do; to have it closed first, add After={ours} "
                                             "to them", units=units, ours="arx-early-custody.service"),
                   f"first:{units}", **t)]
    if what == "back":
        return [_f("custody_alert", "low", tr("{path} is in its place again, and closed", path=path), f"back:{path}:{e.get('at')}",
                   **t)]
    if what == "unarmed":
        return [_f("custody_alert", "crit", tr("there are files in custody and this gate could not close them: {why}. It tries "
                                              "again every 30 seconds; no room opens until then",
                                              why=printable(str(e.get("why")))), "unarmed", **t)]
    return []
